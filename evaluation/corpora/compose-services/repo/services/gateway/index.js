// gateway: the public HTTP entrypoint; forwards requests to the api service.
const http = require("http");

const API_URL = process.env.API_URL || "http://api:8000";

const server = http.createServer((req, res) => {
  const upstream = new URL(req.url, API_URL);
  const proxy = http.get(upstream, (up) => {
    res.writeHead(up.statusCode || 502, up.headers);
    up.pipe(res);
  });
  proxy.on("error", () => {
    res.writeHead(502);
    res.end("bad gateway");
  });
});

server.listen(8080);
