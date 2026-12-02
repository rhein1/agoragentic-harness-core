import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';
import WebSocket, { WebSocketServer } from 'ws';

// ws 8.23.0's default is also the AHP transport's limit: it does not override it.
// Exercise real loopback frames, not a synthetic Receiver 'ping' event. The
// largest case sends only 62 one-byte pings; no flood or memory threshold is used.
const DEFAULT_PENDING_PONG_LIMIT = 60;

async function loopbackPair(t) {
  const server = new WebSocketServer({ host: '127.0.0.1', port: 0 });
  let client;
  t.after(async () => {
    client?.terminate();
    for (const peer of server.clients) peer.terminate();
    await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  });
  await once(server, 'listening');
  const connected = once(server, 'connection');
  client = new WebSocket(`ws://127.0.0.1:${server.address().port}`, {
    followRedirects: false,
    perMessageDeflate: false,
  });
  await once(client, 'open');
  const [peer] = await connected;
  return { client, peer };
}

test('healthy automatic pongs remain enabled and release the pending budget', { timeout: 10000 }, async t => {
  const { client, peer } = await loopbackPair(t);
  for (let i = 0; i < DEFAULT_PENDING_PONG_LIMIT + 2; i++) {
    const pong = once(peer, 'pong');
    peer.ping(Buffer.from([i]));
    const [payload] = await pong;
    assert.deepEqual(payload, Buffer.from([i]));
  }
  assert.equal(client.readyState, WebSocket.OPEN, 'the limit must count pending, not lifetime, pongs');
});

test('default automatic-pong cap terminates a backpressured loopback client', { timeout: 10000 }, async t => {
  const { client, peer } = await loopbackPair(t);
  let automaticPongs = 0;
  const originalPong = client.pong;
  client.pong = function (...args) {
    automaticPongs++;
    return originalPong.apply(this, args);
  };

  // Keep outbound writes pending while inbound frames continue to be decoded.
  // This per-connection seam avoids relying on OS buffer size or machine speed.
  client._socket.cork();
  const closed = once(client, 'close');
  for (let i = 0; i <= DEFAULT_PENDING_PONG_LIMIT; i++) {
    const ping = once(client, 'ping');
    peer.ping(Buffer.from([i]));
    await ping;
    if (i < DEFAULT_PENDING_PONG_LIMIT) assert.equal(client.readyState, WebSocket.OPEN);
  }
  assert.notEqual(client.readyState, WebSocket.OPEN, 'a saturated automatic-pong queue must terminate');
  assert.equal(automaticPongs, DEFAULT_PENDING_PONG_LIMIT, 'no pong may be queued beyond the cap');
  const [code] = await closed;
  assert.equal(code, 1006, 'the backpressured connection must be terminated, not gracefully queued');
});
