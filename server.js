require('dotenv').config();
const express = require('express');
const fs = require('fs');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const app = express();

// Admin login விவரங்கள்
const ADMIN_USER = process.env.ADMIN_USER;
const ADMIN_PASS = process.env.ADMIN_PASS;

if (!ADMIN_USER || !ADMIN_PASS || !process.env.SESSION_SECRET) {
  console.log('பிழை: .env file-ல் ADMIN_USER, ADMIN_PASS, SESSION_SECRET மூன்றும் வேண்டும்');
  process.exit(1);
}

app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false
}));

// users.json-ஐப் படிக்கவும் சேமிக்கவும்
function readUsers() {
  if (fs.existsSync('users.json')) {
    return JSON.parse(fs.readFileSync('users.json'));
  }
  return [];
}

function saveUsers(users) {
  fs.writeFileSync('users.json', JSON.stringify(users, null, 2));
}

// HTML-ஐப் பாதுகாப்பாகக் காட்ட
function escapeHtml(text) {
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// Admin password சரிபார்க்கும் function
function adminAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const [type, encoded] = header.split(' ');

  if (type === 'Basic' && encoded) {
    const decoded = Buffer.from(encoded, 'base64').toString();
    const i = decoded.indexOf(':');
    const user = decoded.slice(0, i);
    const pass = decoded.slice(i + 1);

    if (user === ADMIN_USER && pass === ADMIN_PASS) {
      return next();
    }
  }

  res.set('WWW-Authenticate', 'Basic realm="Admin"');
  res.status(401).send('Login தேவை');
}

// ---------- USER SIDE ----------

// Enquiry சேமிப்பது
app.post('/enquiry', (req, res) => {
  const { name, phone, message } = req.body;

  let list = [];
  if (fs.existsSync('enquiries.json')) {
    list = JSON.parse(fs.readFileSync('enquiries.json'));
  }

  list.push({ name, phone, message, date: new Date().toLocaleString() });
  fs.writeFileSync('enquiries.json', JSON.stringify(list, null, 2));

  res.send('<h2>நன்றி! உங்கள் enquiry கிடைத்தது.</h2><a href="/">திரும்பிச் செல்ல</a>');
});

// Register
app.post('/register', async (req, res) => {
  const { name, email, password } = req.body;
  const users = readUsers();
  const cleanEmail = email.trim().toLowerCase();

  if (users.find(u => u.email === cleanEmail)) {
    return res.send('<h2>இந்த email ஏற்கனவே பதிவு செய்யப்பட்டுள்ளது.</h2><a href="/login.html">Login செய்யுங்கள்</a>');
  }

  const hash = await bcrypt.hash(password, 10);
  users.push({ name, email: cleanEmail, password: hash, role: 'user', date: new Date().toLocaleString() });
  saveUsers(users);

  res.send('<h2>பதிவு வெற்றி! 🎉</h2><a href="/login.html">இப்போது Login செய்யுங்கள்</a>');
});

// Login
app.post('/login', async (req, res) => {
  const users = readUsers();
  const user = users.find(u => u.email === req.body.email.trim().toLowerCase());

  if (user && await bcrypt.compare(req.body.password, user.password)) {
    req.session.email = user.email;
    req.session.name = user.name;
    return res.redirect('/dashboard');
  }

  res.send('<h2>Email அல்லது password தவறு.</h2><a href="/login.html">மீண்டும் முயற்சி</a>');
});

// மாணவர் பக்கம்
app.get('/dashboard', (req, res) => {
  if (!req.session.email) {
    return res.redirect('/login.html');
  }

  res.send(`
    <html><head><meta charset="UTF-8"><title>Dashboard</title></head>
    <body style="font-family:Arial; text-align:center; padding:40px; background:#f4f6fb;">
      <h1>வணக்கம், ${escapeHtml(req.session.name)}! 👋</h1>
      <p>இது உங்கள் மாணவர் பக்கம்.</p>
      <a href="/logout">Logout</a>
    </body></html>
  `);
});

// Logout
app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/'));
});

// ---------- ADMIN SIDE ----------

// Enquiries-ஐப் பார்ப்பது
app.get('/admin', adminAuth, (req, res) => {
  let list = [];
  if (fs.existsSync('enquiries.json')) {
    list = JSON.parse(fs.readFileSync('enquiries.json'));
  }

  const rows = list.map((e, i) => `
    <tr>
      <td>${i + 1}</td>
      <td>${escapeHtml(e.name)}</td>
      <td>${escapeHtml(e.phone)}</td>
      <td>${escapeHtml(e.message)}</td>
      <td>${escapeHtml(e.date)}</td>
      <td>
        <form action="/admin/delete" method="POST" onsubmit="return confirm('நிச்சயமாக நீக்கவா?')">
          <input type="hidden" name="index" value="${i}">
          <button type="submit">Delete</button>
        </form>
      </td>
    </tr>`).join('');

  res.send(`
    <html>
    <head>
      <meta charset="UTF-8">
      <title>Admin - AVpartnersspot</title>
      <style>
        body { font-family: Arial; margin: 0; background: #f4f6fb; }
        header { background: #4f46e5; color: white; padding: 20px; text-align: center; }
        table { border-collapse: collapse; width: 90%; margin: 30px auto; background: white; }
        th, td { border: 1px solid #ddd; padding: 12px; text-align: left; }
        th { background: #e0e7ff; }
      </style>
    </head>
    <body>
      <header><h1>Admin Dashboard</h1></header>
            <div style="text-align:center; margin-top:20px;"><a href="/admin/students">மாணவர் பட்டியலைப் பார்க்க →</a></div>
      <h3 style="text-align:center;">மொத்த Enquiries: ${list.length}</h3>
      <table>
        <tr><th>#</th><th>பெயர்</th><th>Phone</th><th>செய்தி</th><th>தேதி</th><th>Action</th></tr>
        ${rows}
      </table>
    </body>
    </html>
  `);
});

// Enquiry-ஐ நீக்குவது
app.post('/admin/delete', adminAuth, (req, res) => {
  const index = parseInt(req.body.index);

  if (fs.existsSync('enquiries.json')) {
    const list = JSON.parse(fs.readFileSync('enquiries.json'));

    if (index >= 0 && index < list.length) {
      list.splice(index, 1);
      fs.writeFileSync('enquiries.json', JSON.stringify(list, null, 2));
    }
  }

  res.redirect('/admin');
});
// Admin side: பதிவு செய்த மாணவர்களின் பட்டியல்
app.get('/admin/students', adminAuth, (req, res) => {
  const users = readUsers();

  const rows = users.map((u, i) => `
    <tr>
      <td>${i + 1}</td>
      <td>${escapeHtml(u.name)}</td>
      <td>${escapeHtml(u.email)}</td>
      <td>${escapeHtml(u.date)}</td>
    </tr>`).join('');

  res.send(`
    <html>
    <head>
      <meta charset="UTF-8">
      <title>Students - AVpartnersspot</title>
      <style>
        body { font-family: Arial; margin: 0; background: #f4f6fb; }
        header { background: #4f46e5; color: white; padding: 20px; text-align: center; }
        table { border-collapse: collapse; width: 90%; margin: 30px auto; background: white; }
        th, td { border: 1px solid #ddd; padding: 12px; text-align: left; }
        th { background: #e0e7ff; }
        .nav { text-align: center; margin-top: 20px; }
      </style>
    </head>
    <body>
      <header><h1>பதிவு செய்த மாணவர்கள்</h1></header>
      <div class="nav"><a href="/admin">← Enquiries பக்கம்</a></div>
      <h3 style="text-align:center;">மொத்த மாணவர்கள்: ${users.length}</h3>
      <table>
        <tr><th>#</th><th>பெயர்</th><th>Email</th><th>பதிவு செய்த தேதி</th></tr>
        ${rows}
      </table>
    </body>
    </html>
  `);
});
app.listen(3000, () => {
  console.log('Server is running on http://localhost:3000');
});