import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { gzipSync } from 'node:zlib';

/** One recorded request. */
export interface Hit {
  method: string;
  path: string;
  headers: IncomingMessage['headers'];
}

/** A canned response. `delayMs` waits before sending the status line, so it shows up as time to first byte. */
export interface Reply {
  status?: number;
  headers?: Record<string, string | string[]>;
  body?: string | Buffer;
  delayMs?: number;
  gzip?: boolean;
}

export type Handler = (req: IncomingMessage) => Reply | undefined;

export interface Fixture {
  /** Origin of the server, for example http://127.0.0.1:41234. */
  url: string;
  hits: Hit[];
  close: () => Promise<void>;
}

/**
 * Starts a local HTTP server on 127.0.0.1. `routes` maps a path (without the query) to a reply or a function that
 * makes one. The `*` route answers any other path; without it, anything else gets a plain 404.
 */
export async function serve(routes: Record<string, Reply | Handler>): Promise<Fixture> {
  const hits: Hit[] = [];

  const respond = (req: IncomingMessage, res: ServerResponse) => {
    const path = new URL(req.url ?? '/', 'http://x').pathname;
    hits.push({ method: req.method ?? 'GET', path: req.url ?? '/', headers: req.headers });

    const route = routes[path] ?? routes['*'];
    let reply: Reply | undefined = typeof route === 'function' ? route(req) : route;
    reply ??= { status: 404, headers: { 'content-type': 'text/plain' }, body: 'Not found' };

    const send = () => {
      let body = reply.body ?? '';
      const headers: Record<string, string | string[]> = { ...reply.headers };
      if (reply.gzip && String(req.headers['accept-encoding'] ?? '').includes('gzip')) {
        body = gzipSync(body);
        headers['content-encoding'] = 'gzip';
      }
      res.writeHead(reply.status ?? 200, headers);
      res.end(req.method === 'HEAD' ? undefined : body);
    };

    if (reply.delayMs) setTimeout(send, reply.delayMs);
    else send();
  };

  const server: Server = createServer(respond);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;

  return {
    url: `http://127.0.0.1:${port}`,
    hits,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

export const html = (headers: Record<string, string | string[]> = {}): Pick<Reply, 'headers'> => ({
  headers: { 'content-type': 'text/html; charset=utf-8', ...headers },
});
