# NA app

A private work app for two people: chat, clients, ideas, posts, emails and pitches. Plain HTML, CSS and JavaScript. No AI, no ads, no tracking.

This repository holds only the app. The data stays on the phones and in the owners' own Cloudflare account. Never add passwords, codes or client data here.

- `index.html`, `app.css`, `app.js`: the app
- `sw.js`: opens offline and shows notifications. Raise `V` here and in `app.js` with each update
- `worker/worker.js`: the server code for Cloudflare
- `setup.html`: the steps to set it up
