const express = require("express");
const cors = require("cors");
const sqlite3 = require("sqlite3").verbose();
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");

const app = express();
app.use(cors());
app.use(express.json());

const SECRET = "anonymous_secret";

// Database
const db = new sqlite3.Database("./db.sqlite");

db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT
)`);

db.run(`CREATE TABLE IF NOT EXISTS historico (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user TEXT,
    valor REAL,
    cliente REAL,
    maquina REAL,
    painel REAL,
    membro REAL,
    alvejante INTEGER,
    tipo TEXT,
    data DATETIME DEFAULT CURRENT_TIMESTAMP
)`);

// Calculation
function calcular(valor, tipo) {
    let maquina = valor * 0.10;
    let base = valor * 0.90;
    let cliente = tipo === "parceria" ? valor * 0.75 : valor * 0.70;
    let sobra = base - cliente;
    let painel = sobra * 0.05;
    let membro = sobra * 0.95;
    let alvejante = Math.ceil(valor / 500);
    return { valor, cliente, maquina, painel, membro, alvejante, tipo };
}

// Register
app.post("/register", async (req, res) => {
    const { username, password } = req.body;
    const hash = await bcrypt.hash(password, 8);
    db.run("INSERT INTO users (username, password) VALUES (?,?)",
        [username, hash],
        err => {
            if (err) return res.status(400).json({ erro: "Usuário já existe" });
            res.json({ ok: true });
        });
});

// Login
app.post("/login", (req, res) => {
    const { username, password } = req.body;
    db.get("SELECT * FROM users WHERE username = ?", [username], async (err, user) => {
        if (!user) return res.status(404).json({ erro: "Usuário não encontrado" });
        const valid = await bcrypt.compare(password, user.password);
        if (!valid) return res.status(401).json({ erro: "Senha inválida" });
        const token = jwt.sign({ username }, SECRET);
        res.json({ token });
    });
});

// Auth middleware
function auth(req, res, next) {
    const token = req.headers.authorization;
    try {
        req.user = jwt.verify(token, SECRET);
        next();
    } catch {
        res.status(401).json({ erro: "Não autorizado" });
    }
}

// Calculate + save
app.post("/calcular", auth, (req, res) => {
    const { valor, tipo } = req.body;
    const r = calcular(valor, tipo);

    db.run(`INSERT INTO historico (user, valor, cliente, maquina, painel, membro, alvejante, tipo)
    VALUES (?,?,?,?,?,?,?,?)`,
    [req.user.username, r.valor, r.cliente, r.maquina, r.painel, r.membro, r.alvejante, r.tipo]);

    res.json(r);
});

// History
app.get("/historico", auth, (req, res) => {
    db.all("SELECT * FROM historico WHERE user = ? ORDER BY data DESC",
        [req.user.username],
        (err, rows) => res.json(rows));
});

// Serve frontend
app.use(express.static("public"));

app.listen(3000, () => console.log("ANONYMOUS ONLINE"));
