// Touché ! — matchmaking en ligne : associe deux joueurs en attente et relaie leurs messages
export class Lobby {
  constructor(state) { this.state = state; }
  info(ws) { try { return ws.deserializeAttachment() || {} } catch (e) { return {} } }
  set(ws, o) { ws.serializeAttachment(o) }
  send(ws, o) { try { ws.send(JSON.stringify(o)) } catch (e) {} }
  byId(id) { return this.state.getWebSockets(id)[0] }
  count(ex) { const all = this.state.getWebSockets().filter(w => w !== ex); for (const w of all) this.send(w, { t: 'count', n: all.length }) }
  async fetch(req) {
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('websocket attendu', { status: 426 });
    const [client, server] = Object.values(new WebSocketPair());
    const id = crypto.randomUUID().slice(0, 12);
    this.state.acceptWebSocket(server, [id]);
    this.set(server, { id, partner: null });
    this.pair(server);
    this.count();
    return new Response(null, { status: 101, webSocket: client });
  }
  pair(ws) {
    const me = this.info(ws);
    const other = this.state.getWebSockets().find(w => w !== ws && !this.info(w).partner && this.info(w).id);
    if (!other) { this.send(ws, { t: 'wait' }); return }
    const o = this.info(other);
    this.set(other, { id: o.id, partner: me.id }); this.set(ws, { id: me.id, partner: o.id });
    this.send(other, { t: 'match', role: 'host' }); this.send(ws, { t: 'match', role: 'guest' });
  }
  webSocketMessage(ws, msg) {
    if (typeof msg !== 'string' || msg.length > 4096) return;
    const p = this.info(ws).partner; if (!p) return;
    const w = this.byId(p); if (w) { try { w.send(msg) } catch (e) {} }
  }
  gone(ws) {
    const me = this.info(ws); this.set(ws, { id: null, partner: null });
    if (me.partner) { const w = this.byId(me.partner); if (w) { const o = this.info(w); this.set(w, { id: o.id, partner: null }); this.send(w, { t: 'peers', n: 1 }) } }
    this.count(ws);
  }
  webSocketClose(ws) { this.gone(ws); try { ws.close() } catch (e) {} }
  webSocketError(ws) { this.gone(ws) }
}
export default {
  async fetch(req, env) {
    const u = new URL(req.url);
    if (u.pathname === '/ws/match') return env.LOBBY.get(env.LOBBY.idFromName('lobby')).fetch(req);
    return env.ASSETS.fetch(req);
  }
};
