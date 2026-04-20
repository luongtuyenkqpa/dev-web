const express = require('express');
const cors = require('cors');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());

const DB_FILE = './database.json';
const SECRET = process.env.SECRET || "CHANGE_ME_SECRET";

// ================= DB =================
function loadDB() {
    if (!fs.existsSync(DB_FILE)) return {};
    return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
}
function saveDB(data) {
    fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
}

// ================= HELPER =================
function getIP(req) {
    return req.headers['x-forwarded-for'] || req.socket.remoteAddress;
}

function genToken() {
    return crypto.randomBytes(24).toString('hex');
}

function verifySign(data, sign) {
    const hash = crypto
        .createHmac('sha256', SECRET)
        .update(JSON.stringify(data))
        .digest('hex');
    return hash === sign;
}

// ================= RATE LIMIT =================
let ipRequests = {};

function checkRateLimit(ip) {
    const now = Date.now();
    if (!ipRequests[ip]) ipRequests[ip] = [];

    ipRequests[ip] = ipRequests[ip].filter(t => now - t < 10000);

    if (ipRequests[ip].length > 15) return false;

    ipRequests[ip].push(now);
    return true;
}

// ================= HEALTH =================
app.get('/', (req, res) => {
    res.send("🔥 LVT PRO MAX SERVER RUNNING");
});

// ================= CREATE KEY =================
app.post('/create', (req, res) => {
    let { duration, type, maxDevices, vip } = req.body;
    let db = loadDB();

    const key = "LVT-" + Math.random().toString(36).substr(2, 8).toUpperCase();

    const map = {
        sec: 1000,
        min: 60000,
        hour: 3600000,
        day: 86400000
    };

    db[key] = {
        exp: type === "permanent" ? "permanent" : "pending",
        durationMs: map[type] ? map[type] * duration : 0,
        maxDevices: parseInt(maxDevices) || 1,
        devices: [],
        ips: [],
        status: "active",
        vip: vip === "true",
        violation: 0
    };

    saveDB(db);

    res.json({ success: true, key });
});

// ================= CHECK KEY =================
app.post('/check-key', (req, res) => {
    const { key, deviceId, sign } = req.body;
    const ip = getIP(req);

    let db = loadDB();

    if (!checkRateLimit(ip)) {
        return res.json({ success: false, message: "Too many requests" });
    }

    if (!verifySign({ key, deviceId }, sign)) {
        return res.json({ success: false, message: "Invalid signature" });
    }

    if (!key || !db[key]) {
        return res.json({ success: false, message: "Key không tồn tại" });
    }

    let k = db[key];

    if (k.status === 'banned') {
        return res.json({ success: false, message: "Key bị khóa" });
    }

    // anti spam
    if (!k.last) k.last = 0;
    if (Date.now() - k.last < 2000) {
        k.violation++;

        if (k.violation > 5) {
            k.status = 'banned';
        }

        saveDB(db);
        return res.json({ success: false, message: "Spam detected" });
    }

    k.last = Date.now();

    // activate
    if (k.exp === 'pending') {
        k.exp = Date.now() + k.durationMs;
    }

    // expire
    if (k.exp !== 'permanent' && Date.now() > k.exp) {
        return res.json({ success: false, message: "Key hết hạn" });
    }

    // device
    if (!k.devices.includes(deviceId)) {
        if (k.devices.length >= k.maxDevices) {
            return res.json({ success: false, message: "Too many devices" });
        }
        k.devices.push(deviceId);
    }

    // IP
    if (!k.ips.includes(ip)) {
        if (k.ips.length >= 2) {
            return res.json({ success: false, message: "Too many IPs" });
        }
        k.ips.push(ip);
    }

    // token
    const token = genToken();
    k.token = token;
    k.tokenExp = Date.now() + 3600000;

    saveDB(db);

    res.json({
        success: true,
        token,
        role: k.vip ? "VIP" : "NORMAL",
        isVIP: k.vip
    });
});

// ================= VERIFY SESSION =================
app.post('/verify', (req, res) => {
    const { key, token } = req.body;
    let db = loadDB();

    if (!db[key]) return res.json({ valid: false });

    let k = db[key];

    if (k.token !== token) return res.json({ valid: false });
    if (Date.now() > k.tokenExp) return res.json({ valid: false });

    res.json({ valid: true });
});

// ================= RUN =================
app.listen(PORT, () => {
    console.log("🚀 Server running on port " + PORT);
});
