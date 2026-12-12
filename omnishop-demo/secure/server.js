const express = require('express');
const session = require('express-session');
const multer = require('multer');
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');
const app = express();
const PORT = 3001;

const db = new DatabaseSync(':memory:');
db.exec(`
CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, password TEXT);
CREATE TABLE orders(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, pdf_content TEXT);
CREATE TABLE products(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, price INTEGER);
CREATE TABLE merchant_settings(user_id INTEGER PRIMARY KEY, bank_account TEXT);
`);

// seed 同样数据
db.exec(`INSERT INTO users(username,password) VALUES ('alice','password123'),('bob','password456');`);
db.exec(`INSERT INTO orders(user_id,pdf_content) VALUES
(1,'Alice invoice 5001'),
(2,'Bob invoice 5002'),
(2,'Bob invoice 5003');`);
db.exec(`INSERT INTO products(name,price) VALUES ('Apple',10),('Banana',20);`);
db.exec(`INSERT INTO merchant_settings(user_id,bank_account) VALUES (1,'MY-ALICE-0001'),(2,'MY-BOB-0002');`);

// session修复：httpOnly + sameSite strict
app.use(session({
    secret: process.env.SESSION_SECRET || "strong-secure-demo-key",
    resave: false,
    saveUninitialized: false,
    cookie:{
        httpOnly:true,
        sameSite:"strict"
    }
}));

app.use(express.static(path.join(__dirname,"public")));
app.use(express.urlencoded({extended:true}));
app.use(express.json());

// ========= CSRF Token工具函数 =========
function generateCsrfToken(){
    return crypto.randomBytes(16).toString('hex');
}
function requireCsrfToken(req,res,next){
    const token = req.headers['x-csrf-token'] || req.body._csrf;
    if(!token || token !== req.session.csrfToken){
        return res.status(403).json({error:"invalid csrf token"});
    }
    next();
}

// login
app.post('/login',(req,res)=>{
    const {username,password} = req.body;
    const row = db.prepare("SELECT id FROM users WHERE username=? AND password=?").get(username,password);
    if(row){
        req.session.userId = row.id;
        req.session.csrfToken = generateCsrfToken();
        return res.json({ok:true,uid:row.id,csrfToken:req.session.csrfToken});
    }
    res.status(401).json({ok:false});
});

app.get('/me',(req,res)=>{
    if(!req.session.userId) return res.status(401).json();
    const s = db.prepare("SELECT bank_account FROM merchant_settings WHERE user_id=?").get(req.session.userId);
    res.json({userId:req.session.userId,bank_account:s?.bank_account,csrfToken:req.session.csrfToken});
});

// =========2.IDOR修复：校验订单归属 =========
app.get("/api/orders/:order_id/pdf",(req,res)=>{
    if(!req.session.userId) return res.status(401).send("login required");
    const oid = req.params.order_id;
    const ord = db.prepare("SELECT pdf_content,user_id FROM orders WHERE id=?").get(oid);
    if(!ord) return res.status(404).send("not found");
    if(ord.user_id !== req.session.userId){
        return res.status(403).send("forbidden: not your order");
    }
    res.set({"Content-Type":"application/pdf"}).send(ord.pdf_content);
});

// =========3.安全上传：白名单、magic number、随机文件名、私有目录 =========
const privateUploadDir = path.join(__dirname,"private_uploads");
if(!fs.existsSync(privateUploadDir)) fs.mkdirSync(privateUploadDir,{recursive:true});

// 扩展名白名单
const allowedExt = ['.jpg','.jpeg','.png','.gif'];
// magic number 文件头
const magicMap = {
    ".jpg":[0xff,0xd8],
    ".jpeg":[0xff,0xd8],
    ".png":[0x89,0x50],
    ".gif":[0x47,0x49]
};

const storageSecure = multer.diskStorage({
    destination: (req,file,cb)=>cb(null,privateUploadDir),
    filename: (req,file,cb)=>{
        const ext = path.extname(file.originalname).toLowerCase();
        const randName = crypto.randomUUID() + ext;
        cb(null,randName);
    }
});
const uploadSecure = multer({storage:storageSecure});

app.post("/merchant/avatar/upload", uploadSecure.single("avatar"), async (req,res)=>{
    const file = req.file;
    const ext = path.extname(file.originalname).toLowerCase();
    if(!allowedExt.includes(ext)){
        fs.unlinkSync(file.path);
        return res.status(400).json({error:"file extension not allowed"});
    }
    // magic number校验
    const fd = fs.openSync(file.path,'r');
    const buf = Buffer.alloc(2);
    fs.readSync(fd,buf,0,2,0);
    fs.closeSync(fd);
    const expected = magicMap[ext];
    if(buf[0]!==expected[0] || buf[1]!==expected[1]){
        fs.unlinkSync(file.path);
        return res.status(400).json({error:"file magic number invalid"});
    }
    // 文件存在私有目录，不对外web暴露，不返回可直接访问http路径
    res.json({ok:true,note:"saved to private folder, no public url"});
});

// =========4.CORS修复 origin白名单 =========
const allowOrigins = new Set(["http://localhost:3001"]);
app.get("/merchant/sales",(req,res)=>{
    const origin = req.headers.origin;
    if(allowOrigins.has(origin)){
        res.setHeader("Access-Control-Allow-Origin",origin);
        res.setHeader("Access-Control-Allow-Credentials","true");
    }
    res.json({sales:[100,200,300]});
});

// =========5.ORDER-BY SQLi修复：列白名单 =========
app.get("/catalog/filter",(req,res)=>{
    const validCols = ['id','name','price'];
    let sort = req.query.sort || "id";
    if(!validCols.includes(sort)) sort = "id";
    // 使用安全白名单后的列名拼接
    const sql = `SELECT * FROM products ORDER BY ${sort}`;
    const rows = db.prepare(sql).all();
    res.json(rows);
});

// =========6.CSRF修复：增加csrf token校验中间件 =========
app.post("/merchant/settings/bank-account", requireCsrfToken, (req,res)=>{
    if(!req.session.userId) return res.status(401).send("login required");
    const newBank = req.body.bank_account;
    db.prepare(`UPDATE merchant_settings SET bank_account=? WHERE user_id=?`).run(newBank, req.session.userId);
    // 更新csrf token防止重复使用
    req.session.csrfToken = generateCsrfToken();
    res.json({updated:true,newCsrfToken:req.session.csrfToken});
});

app.listen(PORT,()=>{
    console.log(`Secure server listening http://localhost:${PORT}`);
});
