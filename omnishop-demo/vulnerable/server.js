const express = require('express');
const session = require('express-session');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');
const app = express();
const PORT = 3000;

// sqlite 内存数据库初始化
const db = new DatabaseSync(':memory:');
db.exec(`
CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, password TEXT);
CREATE TABLE orders(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, pdf_content TEXT);
CREATE TABLE products(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, price INTEGER);
CREATE TABLE merchant_settings(user_id INTEGER PRIMARY KEY, bank_account TEXT);
`);

// 插入种子测试数据
db.exec(`INSERT INTO users(username,password) VALUES ('alice','password123'),('bob','password456');`);
db.exec(`INSERT INTO orders(user_id,pdf_content) VALUES
(1,'Alice invoice 5001'),
(2,'Bob invoice 5002'),
(2,'Bob invoice 5003');`);
db.exec(`INSERT INTO products(name,price) VALUES ('Apple',10),('Banana',20);`);
db.exec(`INSERT INTO merchant_settings(user_id,bank_account) VALUES (1,'MY-ALICE-0001'),(2,'MY-BOB-0002');`);

// session (漏洞版没有HttpOnly/SameSite严格配置)
app.use(session({
    secret: 'demo-secret-vuln',
    resave: false,
    saveUninitialized: true,
    cookie:{httpOnly:false}
}));

app.use(express.static(path.join(__dirname,'public')));
app.use(express.urlencoded({extended:true}));
app.use(express.json());

// ========= 3.不安全上传：multer直接保存原始文件名到public/uploads =========
const uploadDirVuln = path.join(__dirname,"public/uploads");
if(!fs.existsSync(uploadDirVuln)) fs.mkdirSync(uploadDirVuln,{recursive:true});
const storageVuln = multer.diskStorage({
    destination: (req,file,cb)=>cb(null,uploadDirVuln),
    filename: (req,file,cb)=>cb(null,file.originalname) //直接使用客户端文件名！
});
const uploadVuln = multer({storage:storageVuln});

// login POST /login
app.post('/login',(req,res)=>{
    const {username,password} = req.body;
    const row = db.prepare("SELECT id FROM users WHERE username=? AND password=?").get(username,password);
    if(row){
        req.session.userId = row.id;
        return res.json({ok:true,uid:row.id});
    }
    res.status(401).json({ok:false});
});

// get me
app.get('/me',(req,res)=>{
    if(!req.session.userId) return res.status(401).json();
    const s = db.prepare("SELECT bank_account FROM merchant_settings WHERE user_id=?").get(req.session.userId);
    res.json({userId:req.session.userId,bank_account:s?.bank_account});
});

// =========2.IDOR漏洞：下载发票，完全不校验订单归属 =========
app.get("/api/orders/:order_id/pdf",(req,res)=>{
    const oid = req.params.order_id;
    const ord = db.prepare("SELECT pdf_content FROM orders WHERE id=?").get(oid);
    if(!ord) return res.status(404).send("not found");
    res.set({"Content-Type":"application/pdf"}).send(ord.pdf_content);
});

// =========3.头像上传接口 =========
app.post("/merchant/avatar/upload", uploadVuln.single("avatar"),(req,res)=>{
    res.json({ok:true,path:"/uploads/"+req.file.filename});
});

// =========4.CORS漏洞：* + credentials true =========
app.get("/merchant/sales",(req,res)=>{
    res.setHeader("Access-Control-Allow-Origin","*");
    res.setHeader("Access-Control-Allow-Credentials","true");
    res.json({sales:[100,200,300]});
});

// =========5. ORDER BY SQL注入，sort参数直接拼接SQL字符串 =========
app.get("/catalog/filter",(req,res)=>{
    const sort = req.query.sort || "id";
    // 直接拼接，存在注入点
    const sql = `SELECT * FROM products ORDER BY ${sort}`;
    const rows = db.prepare(sql).all();
    res.json(rows);
});

// =========6.CSRF漏洞 修改收款账户，无csrf校验 =========
app.post("/merchant/settings/bank-account",(req,res)=>{
    if(!req.session.userId) return res.status(401).send("login required");
    const newBank = req.body.bank_account;
    db.prepare(`UPDATE merchant_settings SET bank_account=? WHERE user_id=?`).run(newBank, req.session.userId);
    res.json({updated:true});
});

app.listen(PORT,()=>{
    console.log(`Vulnerable server listening http://localhost:${PORT}`);
});
