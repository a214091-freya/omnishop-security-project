# OmniShop Vulnerable Version (port 3000)

Deliberately vulnerable teaching target for TTTN3133 Secure Programming.
Requirement: Node.js >= 22.5 (built-in node:sqlite)

Run:
    npm install
    node server.js
Server: http://localhost:3000

Demo accounts:  alice / password123 (uid 1)   bob / password456 (uid 2)

Attack cases:
1. DOM-XSS   open: http://localhost:3000/product.html#comment=<img src=x onerror=alert(document.cookie)>
2. IDOR      GET  http://localhost:3000/api/orders/2/pdf   (download another user's invoice)
3. Upload    POST http://localhost:3000/merchant/avatar/upload  (original filename, public dir)
4. CORS      GET  http://localhost:3000/merchant/sales  with header Origin: http://evil.com
5. SQLi      GET  http://localhost:3000/catalog/filter?sort=(CASE WHEN (1=1) THEN price ELSE name END)
6. CSRF      POST http://localhost:3000/merchant/settings/bank-account  (no CSRF token)
