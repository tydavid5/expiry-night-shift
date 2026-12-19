import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
http.createServer((req, res) => {
  if (req.url === "/" || req.url === "/index.html") {
    res.writeHead(200, { "content-type": "text/html" });
    res.end(fs.readFileSync(path.join(root, "index.html")));
  } else { res.writeHead(404); res.end("not found"); }
}).listen(process.env.PORT || 4173, () => console.log(`Expiry dashboard on http://localhost:${process.env.PORT || 4173}`));
