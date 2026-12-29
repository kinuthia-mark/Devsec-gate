// Deliberately vulnerable: this app exists to be scanned. Never deploy it.
const http = require("http");
const ejs = require("ejs");

const page = ejs.render("<h1><%= title %></h1><p><%= text %></p>", {
  title: "Devsec-gate demo",
  text: "Deliberately vulnerable. Its old packages are here to be found by the scan.",
});

http.createServer((request, response) => {
  response.setHeader("Content-Type", "text/html; charset=utf-8");
  response.end(page);
}).listen(3000);
