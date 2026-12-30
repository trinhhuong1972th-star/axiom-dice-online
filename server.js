const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const path = require("path");

const app = express();
const db = new Database("axiom.sqlite");
const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET = process.env.SESSION_SECRET || "dev-only-change-this-secret";

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 7 * 24 * 60 * 60 * 1000 }
}));

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  points INTEGER NOT NULL DEFAULT 1000,
  role TEXT NOT NULL DEFAULT 'player',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS point_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  admin_id INTEGER,
  amount INTEGER NOT NULL,
  note TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS rolls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  d1 INTEGER NOT NULL, d2 INTEGER NOT NULL, d3 INTEGER NOT NULL,
  total INTEGER NOT NULL, result TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

const adminName = process.env.ADMIN_USERNAME || "admin";
const adminPass = process.env.ADMIN_PASSWORD || "change-this-admin-password";
if (!db.prepare("SELECT id FROM users WHERE username=?").get(adminName)) {
  const hash = bcrypt.hashSync(adminPass, 12);
  db.prepare("INSERT INTO users(username,password_hash,role,points) VALUES(?,?,?,?)")
    .run(adminName, hash, "admin", 100000);
  console.log(`Admin created: ${adminName}. Set ADMIN_PASSWORD before deployment.`);
}

const userView = u => ({ id: u.id, username: u.username, points: u.points, role: u.role });
const requireAuth = (req,res,next) => req.session.userId ? next() : res.status(401).json({error:"Vui lòng đăng nhập."});
const requireAdmin = (req,res,next) => {
  if (!req.session.userId) return res.status(401).json({error:"Vui lòng đăng nhập."});
  const u = db.prepare("SELECT role FROM users WHERE id=?").get(req.session.userId);
  if (!u || u.role !== "admin") return res.status(403).json({error:"Không có quyền ADMIN."});
  next();
};

app.post("/api/register", (req,res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return res.status(400).json({error:"Tên tài khoản 3–20 ký tự, chỉ gồm chữ, số và dấu _."});
  if (password.length < 8 || password.length > 72) return res.status(400).json({error:"Mật khẩu phải từ 8 đến 72 ký tự."});
  if (username.toLowerCase() === adminName.toLowerCase()) return res.status(400).json({error:"Tên tài khoản không khả dụng."});
  try {
    const hash = bcrypt.hashSync(password, 12);
    const info = db.prepare("INSERT INTO users(username,password_hash,points) VALUES(?,?,1000)").run(username,hash);
    req.session.userId = info.lastInsertRowid;
    res.json({user:userView(db.prepare("SELECT * FROM users WHERE id=?").get(info.lastInsertRowid))});
  } catch { res.status(409).json({error:"Tên tài khoản đã tồn tại."}); }
});

app.post("/api/login", (req,res) => {
  const u = db.prepare("SELECT * FROM users WHERE username=?").get(String(req.body.username || "").trim());
  if (!u || !bcrypt.compareSync(String(req.body.password || ""),u.password_hash)) return res.status(401).json({error:"Sai tài khoản hoặc mật khẩu."});
  req.session.userId = u.id;
  res.json({user:userView(u)});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me",requireAuth,(req,res)=>{
  const u=db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId);
  res.json({user:userView(u)});
});
app.get("/api/history",requireAuth,(req,res)=>{
  const rows=db.prepare("SELECT d1,d2,d3,total,result,created_at FROM rolls WHERE user_id=? ORDER BY id DESC LIMIT 20").all(req.session.userId);
  res.json({history:rows});
});

// Casual dice roll only: no stake, no wager, and no loss of points.
app.post("/api/roll",requireAuth,(req,res)=>{
  const d=[1,2,3].map(()=>1+Math.floor(Math.random()*6));
  const total=d.reduce((a,b)=>a+b,0);
  const result=total>=11?"TÀI":"XỈU";
  const insert=db.prepare("INSERT INTO rolls(user_id,d1,d2,d3,total,result) VALUES(?,?,?,?,?,?)");
  insert.run(req.session.userId,...d,total,result);
  const user=db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId);
  res.json({dice:d,total,result,user:userView(user)});
});

app.get("/api/admin/users",requireAdmin,(req,res)=>{
  const users=db.prepare("SELECT id,username,points,role,created_at FROM users ORDER BY id DESC LIMIT 200").all();
  res.json({users});
});
app.post("/api/admin/points",requireAdmin,(req,res)=>{
  const userId=Number(req.body.userId), amount=Number(req.body.amount), note=String(req.body.note||"Điều chỉnh xu thưởng").slice(0,120);
  if (!Number.isInteger(userId) || !Number.isInteger(amount) || amount===0 || Math.abs(amount)>1000000)
    return res.status(400).json({error:"Số xu phải là số nguyên khác 0, tối đa 1.000.000."});
  const target=db.prepare("SELECT id,username,points FROM users WHERE id=?").get(userId);
  if (!target) return res.status(404).json({error:"Không tìm thấy người chơi."});
  if (target.points+amount<0) return res.status(400).json({error:"Số dư không thể âm."});
  const tx=db.transaction(()=>{
    db.prepare("UPDATE users SET points=points+? WHERE id=?").run(amount,userId);
    db.prepare("INSERT INTO point_log(user_id,admin_id,amount,note) VALUES(?,?,?,?)").run(userId,req.session.userId,amount,note);
  });
  tx();
  res.json({ok:true,username:target.username,newPoints:target.points+amount});
});
app.get("/api/admin/logs",requireAdmin,(req,res)=>{
  const logs=db.prepare(`SELECT l.amount,l.note,l.created_at,u.username
    FROM point_log l JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 100`).all();
  res.json({logs});
});

app.listen(PORT,()=>console.log(`Axiom Dice running on port ${PORT}`));
