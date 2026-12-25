import { WebSocketServer } from 'ws';
import type WebSocket from 'ws';
import http from 'http';
import type { IncomingMessage, ServerResponse } from 'http';
import type { Socket } from 'node:net';
import urlJoin from 'url-join';

/** A moleculer-web request, with what this mixin and the gateway add to it. */
export interface WebSocketRequest extends IncomingMessage {
  baseUrl: string;
  originalUrl: string;
  parsedUrl: string;
  $params: Record<string, unknown>;
  $ctx: { meta: Record<string, unknown> };
  webSocketRequestHandler?: () => Promise<WebSocket>;
}

/** A WebSocket connection, as the handlers receive it. */
export interface Connection {
  server: WebSocketServer;
  request: WebSocketRequest;
  response: ServerResponse;
  requestUrl: string;
  baseUrl: string;
  parsedUrl: string;
  params: Record<string, unknown>;
  webSocket: WebSocket;
  send: WebSocket['send'];
}

/** The callbacks a WebSocket route registers. */
export interface WebSocketHandlers {
  onConnection: (connection: Connection) => void;
  onClose: (event: unknown, connection: Connection) => void;
  onMessage: (message: WebSocket.RawData | string, connection: Connection) => void;
  onError: (event: unknown, connection: Connection) => void;
}

/** The parameters of the addWebSocketRoute action, once Moleculer's validator has applied the defaults. */
interface AddWebSocketRouteParams {
  name: string;
  route: string;
  authorization: boolean;
  authentication: boolean;
  use: unknown[];
  handlers: WebSocketHandlers;
}

/** The parts of the API gateway service (moleculer-web plus this mixin) the mixin uses. */
interface WebSocketMixinThis {
  name: string;
  settings: { baseUrl: string | null };
  connections: Connection[];
  wss?: WebSocketServer;
  server: { on: (event: 'upgrade', listener: WebSocketMixinThis['upgradeHandler']) => void };
  logger: { info: (...args: unknown[]) => void };
  actions: { addRoute: (params: { route: Record<string, unknown> }) => unknown };
  httpHandler: (request: IncomingMessage, response: ServerResponse) => unknown;
  upgradeHandler: (request: WebSocketRequest, socket: Socket, head: Buffer) => unknown;
  handleWsRequest: (
    request: WebSocketRequest,
    response: ServerResponse,
    next: () => void,
    handlers: WebSocketHandlers
  ) => Promise<void>;
  delayConnectionClosing: (incomingRequest: WebSocketRequest, serverResponse: ServerResponse) => Promise<void>;
}

/**
 * This mixin adds the ability to create WebSocket routes to the moleculer-web API Gateway.
 * The mixin adds a new action `addWebSocketRoute` to the service.
 * The action takes the following parameters:
 * - name: The name of the route.
 * - route: The route path.
 * - authorization: Whether to require authorization.
 * - authentication: Whether to require authentication.
 * - use: An array of middleware functions to use.
 * - handlers: An object with the following webSocket event callbacks:
 * - onConnection: (connection)
 * - onClose: (event, connection)
 * - onMessage: (message, connection)
 * - onError: (event, connection)
 */
export const WebSocketMixin = {
  name: 'websocket',
  settings: {
    baseUrl: null
  },
  created(this: WebSocketMixinThis) {
    this.connections = [];
    if (!this.settings.baseUrl) throw new Error('The websocket api mixin requires the `baseUrl` setting.');
  },
  started(this: WebSocketMixinThis) {
    // Listen to upgrade requests and handle them with `upgradeHandler`.
    // This will attach a `webSocketRequestHandler` to upgrade the
    // connection and get a web socket object.
    this.wss = new WebSocketServer({ noServer: true });
    this.server.on('upgrade', this.upgradeHandler);
  },
  actions: {
    // TODO: support interval-based pings?
    /** See description in service comment. */
    addWebSocketRoute: {
      params: {
        name: { type: 'string' },
        route: { type: 'string' },
        authorization: { type: 'boolean', default: false },
        authentication: { type: 'boolean', default: false },
        use: { type: 'array', items: 'function', default: [] },
        handlers: {
          $$type: 'object',
          // eslint-disable-next-line @typescript-eslint/no-empty-function
          onConnection: { type: 'function', default: () => {} },
          // eslint-disable-next-line @typescript-eslint/no-empty-function
          onClose: { type: 'function', default: () => {} },
          // eslint-disable-next-line @typescript-eslint/no-empty-function
          onMessage: { type: 'function', default: () => {} },
          // eslint-disable-next-line @typescript-eslint/no-empty-function
          onError: { type: 'function', default: () => {} }
        }
      },
      async handler(this: WebSocketMixinThis, ctx: { params: AddWebSocketRouteParams }) {
        const { name, route, authorization, authentication, use, handlers } = ctx.params;

        // Use the service's regular route handler but add some mixins.
        this.actions.addRoute({
          route: {
            name,
            authorization,
            authentication,
            path: route,
            bodyParsers: false,
            callOptions: { timeout: 0 },
            aliases: {
              'GET /': [
                // Add provided mixins.
                ...use,
                // Handle the upgrade and register the callbacks (or error on non-ws requests).
                (request: WebSocketRequest, response: ServerResponse, next: () => void) =>
                  this.handleWsRequest(request, response, next, handlers),
                // The alias route array needs to have an action after the middleware functions.
                `${this.name}.onWsConnection`
              ]
            },
            // Prevent ws connections from being closed by the lifecycle methods.
            onAfterCall: (
              ctx: unknown,
              bla: unknown,
              incomingRequest: WebSocketRequest,
              serverResponse: ServerResponse
            ) => this.delayConnectionClosing(incomingRequest, serverResponse)
          }
        });
      }
    },
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    onWsConnection(ctx: unknown) {
      // Just a dummy function to satisfy the alias middleware handler above.
      // You can access the connection object with `ctx.meta.connection`.
      // Warning: This action is also called, if the connection fails.
      // In this case, `ctx.meta.connection` is unset.
    }
  },

  methods: {
    /**
     * @param request The moleculer-web request.
     * @param response The node http server response.
     * @param next The next callback.
     * @param handlers The handlers to register.
     */
    async handleWsRequest(
      this: WebSocketMixinThis,
      request: WebSocketRequest,
      response: ServerResponse,
      next: () => void,
      handlers: WebSocketHandlers
    ) {
      if (!request.webSocketRequestHandler) {
        response.statusCode = 426;
        response.statusMessage = 'Upgrade Required: Not a WebSocket request';
        next();
        return;
      }
      const wss = new WebSocketServer({
        noServer: true
      });

      // The existence of the handler indicates, we can perform a WS handshake.
      // The call will do that and return the webSocket (see method `upgradeHandler`).
      const webSocket = await request.webSocketRequestHandler();

      // Create a new connection object (passed to all event handlers).
      const wsBase = (this.settings.baseUrl as string).replace(/^http/, 'ws');
      const connection: Connection = {
        server: wss,
        request,
        response,
        // The registered route (e.g. <wsBase>/sockets/:foo)
        baseUrl: urlJoin(wsBase, request.baseUrl),
        // The URL path as requested by the client (including URL params, e.g. <wsBase>/sockets/bar1?p2=v2).
        requestUrl: urlJoin(wsBase, request.originalUrl),
        // The parsed URL path without URL params (e.g. <wsBase>/sockets/bar1).
        parsedUrl: urlJoin(wsBase, request.parsedUrl),
        // The context params (URL params + registered params (e.g. {foo: "bar1", p2: "v2"}))
        params: request.$params,
        webSocket,
        send: webSocket.send
      };

      // Add event listeners registered by the caller.
      webSocket.addEventListener('close', e => handlers.onClose(e, connection));
      webSocket.addEventListener('message', e => handlers.onMessage(e.data, connection));
      webSocket.addEventListener('error', e => handlers.onError(e, connection));

      // Remove connections, when they close.
      webSocket.addEventListener('close', () => {
        this.connections = this.connections.filter(c => c !== connection);
      });

      // Add connection to the list of connections.
      this.connections.push(connection);

      // Trigger connected event.
      handlers.onConnection(connection);

      // Attach connection to ctx.
      request.$ctx.meta.connection = connection;

      // Handle next middleware.
      next();

      this.logger.info('New WebSocket registered with URI: ', connection.requestUrl);
    },

    /**
     * Inspired by https://codeberg.org/kitten/app/src/branch/main/src/Server.js#L1042
     * @param request The request
     * @param socket The socket
     * @param head The first packet of the request
     * @returns `this.httpHandler(request, response)`
     */
    upgradeHandler(this: WebSocketMixinThis, request: WebSocketRequest, socket: Socket, head: Buffer) {
      const response = new http.ServerResponse(request);
      response.assignSocket(socket);

      // Avoid hanging onto upgradeHead as this will keep the entire
      // slab buffer used by node alive.
      const copyOfHead = Buffer.alloc(head.length);
      head.copy(copyOfHead);

      response.on('finish', () => {
        if (response.socket !== null) {
          response.socket.destroy();
        }
      });

      // Add a handler that indicates a web socket request.
      // Calling the handler will perform the ws upgrade handshake and return the webSocket.
      request.webSocketRequestHandler = () =>
        new Promise(resolve => {
          this.wss?.handleUpgrade(request, request.socket, copyOfHead, ws => {
            this.wss?.emit('connection', ws, request);
            resolve(ws);
          });
        });

      return this.httpHandler(request, response);
    },

    /**
     * Delay the connection closing until the web socket is closed, if this is a websocket connection.
     * @param incomingRequest The incoming moleculer-web request.
     * @param serverResponse The node http server response.
     */
    async delayConnectionClosing(
      this: WebSocketMixinThis,
      incomingRequest: WebSocketRequest,
      serverResponse: ServerResponse
    ) {
      // Don't return, if this is an open websocket, otherwise the connection will be closed.
      if (incomingRequest.webSocketRequestHandler) {
        // Only resolve, once the socket closes.
        await new Promise<void>((resolve, reject) => {
          serverResponse.socket!.on('close', resolve);
          serverResponse.socket!.on('error', reject);

          // If already closed, return immediately.
          if (serverResponse.socket!.closed) {
            resolve();
          }
        });
      }
    }
  }
};
