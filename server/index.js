import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import Database from "better-sqlite3";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { Server } from "socket.io";

const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "4231";
if (!JWT_SECRET || JWT_SECRET.length < 32) throw new Error("Set JWT_SECRET to a random secret of at least 32 characters.");
const db = new Database(process.env.DB_PATH || "gahun-chess.sqlite");
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL COLLATE NOCASE UNIQUE, password_hash TEXT NOT NULL, display_name TEXT NOT NULL, avatar TEXT DEFAULT '', bio TEXT DEFAULT '', banned INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS games (id INTEGER PRIMARY KEY AUTOINCREMENT, white_id INTEGER, black_id INTEGER, result TEXT DEFAULT 'in_progress', pgn TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP, finished_at TEXT);
CREATE TABLE IF NOT EXISTS friendships (user_id INTEGER NOT NULL, friend_id INTEGER NOT NULL, status TEXT DEFAULT 'pending', UNIQUE(user_id, friend_id));
`);
const app = express();
// Comma-separated list of extra origins allowed to call the API (not needed when this server also serves the client).
const origin = (process.env.CLIENT_ORIGIN || "http://localhost:5173").split(",").map(o => o.trim().replace(/\/$/, ""));
app.use(cors({ origin }));
app.use(express.json({ limit: "2mb" }));
const http = createServer(app);
const io = new Server(http, { cors: { origin } });
app.use(express.static(fileURLToPath(new URL("../client/dist", import.meta.url))));
const online = new Map();
function tokenFor(user) { return jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: "14d" }); }
function auth(req,res,next) { try { const raw=(req.headers.authorization||"").replace(/^Bearer /,""); req.user=jwt.verify(raw,JWT_SECRET); const user=db.prepare("SELECT id,username,display_name,avatar,bio,banned FROM users WHERE id=?").get(req.user.id); if(!user||user.banned)return res.status(403).json({error:"Аккаунт недоступен."}); req.profile=user; next(); } catch { res.status(401).json({error:"Войдите в аккаунт."}); } }
const publicUser=u=>({id:u.id,username:u.username,displayName:u.display_name,avatar:u.avatar||"",bio:u.bio||"",online:online.has(u.id)});
app.get("/api/health",(_,res)=>res.json({ok:true,name:"Gahun Chess"}));
app.post("/api/register",async(req,res)=>{const username=String(req.body.username||"").trim(),password=String(req.body.password||"");if(!/^[a-zA-Z0-9_]{3,18}$/.test(username))return res.status(400).json({error:"Ник: 3–18 символов, латиница, цифры и _."});if(password.length<6)return res.status(400).json({error:"Пароль должен содержать минимум 6 символов."});try{const hash=await bcrypt.hash(password,12);const result=db.prepare("INSERT INTO users(username,password_hash,display_name) VALUES(?,?,?)").run(username,hash,username);const user=db.prepare("SELECT * FROM users WHERE id=?").get(result.lastInsertRowid);res.json({token:tokenFor(user),user:publicUser(user)});}catch{return res.status(409).json({error:"Этот ник уже занят."});}});
app.post("/api/login",async(req,res)=>{const username=String(req.body.username||"").trim(),password=String(req.body.password||"");const user=db.prepare("SELECT * FROM users WHERE username=? COLLATE NOCASE").get(username);if(!user||!(await bcrypt.compare(password,user.password_hash)))return res.status(401).json({error:"Неверный ник или пароль."});if(user.banned)return res.status(403).json({error:"Этот аккаунт заблокирован."});res.json({token:tokenFor(user),user:publicUser(user)});});
app.get("/api/me",auth,(req,res)=>res.json({user:publicUser(req.profile)}));
app.patch("/api/profile",auth,(req,res)=>{const displayName=String(req.body.displayName||"").trim().slice(0,30),avatar=String(req.body.avatar||"").slice(0,500000),bio=String(req.body.bio||"").trim().slice(0,160);if(!displayName)return res.status(400).json({error:"Укажите отображаемое имя."});db.prepare("UPDATE users SET display_name=?,avatar=?,bio=? WHERE id=?").run(displayName,avatar,bio,req.user.id);res.json({user:publicUser(db.prepare("SELECT * FROM users WHERE id=?").get(req.user.id))});});
app.get("/api/players",auth,(req,res)=>{const rows=db.prepare("SELECT id,username,display_name,avatar,bio FROM users WHERE banned=0 AND id<>? ORDER BY username LIMIT 100").all(req.user.id);res.json({players:rows.map(publicUser)});});
app.post("/api/friends/request",auth,(req,res)=>{const id=Number(req.body.userId);if(!id||id===req.user.id||!db.prepare("SELECT id FROM users WHERE id=? AND banned=0").get(id))return res.status(400).json({error:"Игрок не найден."});try{db.prepare("INSERT INTO friendships(user_id,friend_id,status) VALUES(?,?,'pending')").run(req.user.id,id);}catch{return res.status(409).json({error:"Запрос уже существует."});}res.json({ok:true});});
app.get("/api/friends",auth,(req,res)=>{const rows=db.prepare(`SELECT u.id,u.username,u.display_name,u.avatar,u.bio,f.status FROM friendships f JOIN users u ON u.id=CASE WHEN f.user_id=? THEN f.friend_id ELSE f.user_id END WHERE (f.user_id=? OR f.friend_id=?) AND u.banned=0`).all(req.user.id,req.user.id,req.user.id);res.json({friends:rows.map(u=>({...publicUser(u),status:u.status}))});});
app.post("/api/friends/accept",auth,(req,res)=>{const id=Number(req.body.userId);const r=db.prepare("UPDATE friendships SET status='accepted' WHERE user_id=? AND friend_id=?").run(id,req.user.id);res.json({ok:r.changes>0});});
app.post("/api/admin/login",(req,res)=>{if(String(req.body.password||"")!==ADMIN_PASSWORD)return res.status(401).json({error:"Неверный пароль организатора."});res.json({adminToken:jwt.sign({admin:true},JWT_SECRET,{expiresIn:"2h"})});});
function admin(req,res,next){try{const t=(req.headers.authorization||"").replace(/^Bearer /,"");const p=jwt.verify(t,JWT_SECRET);if(!p.admin)throw Error();next();}catch{return res.status(401).json({error:"Нет доступа организатора."});}}
app.get("/api/admin/players",admin,(_,res)=>res.json({players:db.prepare("SELECT id,username,display_name,banned,created_at FROM users ORDER BY id DESC").all()}));
app.patch("/api/admin/player/:id",admin,(req,res)=>{const id=Number(req.params.id),banned=!!req.body.banned,displayName=String(req.body.displayName||"").trim().slice(0,30);if(displayName)db.prepare("UPDATE users SET display_name=? WHERE id=?").run(displayName,id);db.prepare("UPDATE users SET banned=? WHERE id=?").run(banned?1:0,id);res.json({ok:true});});
app.get("/api/games",auth,(req,res)=>res.json({games:db.prepare("SELECT * FROM games WHERE white_id=? OR black_id=? ORDER BY id DESC LIMIT 50").all(req.user.id,req.user.id)}));
app.post("/api/games",auth,(req,res)=>{const opponent=Number(req.body.opponentId);const result=db.prepare("INSERT INTO games(white_id,black_id) VALUES(?,?)").run(req.user.id,opponent||null);res.json({gameId:result.lastInsertRowid});});
app.patch("/api/games/:id",auth,(req,res)=>{const game=db.prepare("SELECT * FROM games WHERE id=? AND (white_id=? OR black_id=?)").get(Number(req.params.id),req.user.id,req.user.id);if(!game)return res.status(404).json({error:"Партия не найдена."});db.prepare("UPDATE games SET pgn=?,result=?,finished_at=CASE WHEN ?<>'in_progress' THEN CURRENT_TIMESTAMP ELSE finished_at END WHERE id=?").run(String(req.body.pgn||""),String(req.body.result||"in_progress"),String(req.body.result||"in_progress"),game.id);res.json({ok:true});});
io.use((socket,next)=>{try{const p=jwt.verify(socket.handshake.auth?.token||"",JWT_SECRET);socket.userId=p.id;next();}catch{next(new Error("Не авторизован"));}});
io.on("connection",socket=>{online.set(socket.userId,socket.id);io.emit("presence",{userId:socket.userId,online:true});socket.on("join-game",gameId=>socket.join("game:"+Number(gameId)));socket.on("game-event",({gameId,event})=>socket.to("game:"+Number(gameId)).emit("game-event",{from:socket.userId,event}));socket.on("disconnect",()=>{online.delete(socket.userId);io.emit("presence",{userId:socket.userId,online:false});});});
http.listen(PORT,()=>console.log("Gahun Chess server listening on "+PORT));
