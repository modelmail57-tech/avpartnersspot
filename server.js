require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const mongoose = require('mongoose');
const crypto = require('crypto');

const app = express();

const ADMIN_USER = process.env.ADMIN_USER;
const ADMIN_PASS = process.env.ADMIN_PASS;
const SESSION_SECRET = process.env.SESSION_SECRET;
const MONGODB_URI = process.env.MONGODB_URI;
const PORT = process.env.PORT || 3000;

if (!ADMIN_USER || !ADMIN_PASS || !SESSION_SECRET || !MONGODB_URI) {
  console.log('பிழை: .env file-ல் ADMIN_USER, ADMIN_PASS, SESSION_SECRET, MONGODB_URI நான்கும் வேண்டும்');
  process.exit(1);
}

app.set('trust proxy', 1);
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: 'auto', maxAge: 1000 * 60 * 60 * 24 * 7 }
}));

// ---------- Database மாதிரிகள் ----------
const User = mongoose.model('User', new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 100 },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  password: { type: String, required: true },
  role: { type: String, default: 'user' },
  createdAt: { type: Date, default: Date.now }
}));

const Enquiry = mongoose.model('Enquiry', new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 100 },
  phone: { type: String, required: true, trim: true, maxlength: 30 },
  message: { type: String, required: true, trim: true, maxlength: 1000 },
  createdAt: { type: Date, default: Date.now }
}));

// ---------- உதவி functions ----------
function escapeHtml(text) {
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatDate(d) {
  return new Date(d).toLocaleString('en-GB', { timeZone: 'Asia/Colombo' });
}

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function adminAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const [type, encoded] = header.split(' ');

  if (type === 'Basic' && encoded) {
    const decoded = Buffer.from(encoded, 'base64').toString();
    const i = decoded.indexOf(':');
    const user = decoded.slice(0, i);
    const pass = decoded.slice(i + 1);

    if (safeEqual(user, ADMIN_USER) && safeEqual(pass, ADMIN_PASS)) {
      return next();
    }
  }

  res.set('WWW-Authenticate', 'Basic realm="Admin"');
  res.status(401).send('Login தேவை');
}

function adminPage(title, body) {
  return `
    <html>
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1.0">
      <title>${title} - AVpartnersspot</title>
      <style>
        body { font-family: Arial; margin: 0; background: #f4f6fb; }
        header { background: #4f46e5; color: white; padding: 20px; text-align: center; }
        .nav { text-align: center; margin: 20px 0; }
        .nav a { margin: 0 12px; color: #4f46e5; font-weight: bold; }
        .wrap { overflow-x: auto; }
        table { border-collapse: collapse; width: 92%; margin: 20px auto; background: white; }
        th, td { border: 1px solid #ddd; padding: 12px; text-align: left; }
        th { background: #e0e7ff; }
      </style>
    </head>
    <body>
      <header><h1>${title}</h1></header>
      <div class="nav"><a href="/admin">Enquiries</a><a href="/admin/students">மாணவர்கள்</a></div>
      ${body}
    </body>
    </html>`;
}

// ---------- USER SIDE ----------

app.post('/enquiry', async (req, res) => {
  try {
    await Enquiry.create({
      name: req.body.name,
      phone: req.body.phone,
      message: req.body.message
    });
    res.send('<h2>நன்றி! உங்கள் enquiry கிடைத்தது.</h2><a href="/">திரும்பிச் செல்ல</a>');
  } catch (err) {
    res.status(400).send('<h2>தகவலைச் சரிபார்த்து மீண்டும் முயற்சிக்கவும்.</h2><a href="/">திரும்பிச் செல்ல</a>');
  }
});

app.post('/register', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!name || !email || password.length < 6) {
      return res.status(400).send('<h2>பெயர், email, குறைந்தது 6 எழுத்து password வேண்டும்.</h2><a href="/register.html">மீண்டும் முயற்சி</a>');
    }

    const exists = await User.findOne({ email });
    if (exists) {
      return res.send('<h2>இந்த email ஏற்கனவே பதிவு செய்யப்பட்டுள்ளது.</h2><a href="/login.html">Login செய்யுங்கள்</a>');
    }

    const hash = await bcrypt.hash(password, 10);
    await User.create({ name, email, password: hash });

    res.send('<h2>பதிவு வெற்றி! 🎉</h2><a href="/login.html">இப்போது Login செய்யுங்கள்</a>');
  } catch (err) {
    console.log(err);
    res.status(500).send('<h2>பிழை ஏற்பட்டது. மீண்டும் முயற்சிக்கவும்.</h2><a href="/register.html">திரும்பிச் செல்ல</a>');
  }
});

app.post('/login', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const user = await User.findOne({ email });

    if (user && await bcrypt.compare(password, user.password)) {
      req.session.userId = user._id.toString();
      req.session.name = user.name;
      return res.redirect('/dashboard');
    }

    res.send('<h2>Email அல்லது password தவறு.</h2><a href="/login.html">மீண்டும் முயற்சி</a>');
  } catch (err) {
    console.log(err);
    res.status(500).send('<h2>பிழை ஏற்பட்டது. மீண்டும் முயற்சிக்கவும்.</h2><a href="/login.html">திரும்பிச் செல்ல</a>');
  }
});

app.get('/dashboard', (req, res) => {
  if (!req.session.userId) {
    return res.redirect('/login.html');
  }

  res.send(`
    <html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Dashboard</title></head>
    <body style="font-family:Arial; text-align:center; padding:40px; background:#f4f6fb;">
      <h1>வணக்கம், ${escapeHtml(req.session.name)}! 👋</h1>
      <p>இது உங்கள் மாணவர் பக்கம்.</p>
      <a href="/logout">Logout</a>
    </body></html>
  `);
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/'));
});

// ---------- ADMIN SIDE ----------

app.get('/admin', adminAuth, async (req, res) => {
  try {
    const list = await Enquiry.find().sort({ createdAt: -1 });

    const rows = list.map((e, i) => `
      <tr>
        <td>${i + 1}</td>
        <td>${escapeHtml(e.name)}</td>
        <td>${escapeHtml(e.phone)}</td>
        <td>${escapeHtml(e.message)}</td>
        <td>${escapeHtml(formatDate(e.createdAt))}</td>
        <td>
          <form action="/admin/delete" method="POST" onsubmit="return confirm('நிச்சயமாக நீக்கவா?')">
            <input type="hidden" name="id" value="${e._id}">
            <button type="submit">Delete</button>
          </form>
        </td>
      </tr>`).join('');

    res.send(adminPage('Admin Dashboard', `
      <h3 style="text-align:center;">மொத்த Enquiries: ${list.length}</h3>
      <div class="wrap">
        <table>
          <tr><th>#</th><th>பெயர்</th><th>Phone</th><th>செய்தி</th><th>தேதி</th><th>Action</th></tr>
          ${rows}
        </table>
      </div>`));
  } catch (err) {
    console.log(err);
    res.status(500).send('பிழை ஏற்பட்டது');
  }
});

app.post('/admin/delete', adminAuth, async (req, res) => {
  try {
    const id = String(req.body.id || '');
    if (mongoose.isValidObjectId(id)) {
      await Enquiry.findByIdAndDelete(id);
    }
    res.redirect('/admin');
  } catch (err) {
    console.log(err);
    res.status(500).send('பிழை ஏற்பட்டது');
  }
});

app.get('/admin/students', adminAuth, async (req, res) => {
  try {
    const users = await User.find().sort({ createdAt: -1 });

    const rows = users.map((u, i) => `
      <tr>
        <td>${i + 1}</td>
        <td>${escapeHtml(u.name)}</td>
        <td>${escapeHtml(u.email)}</td>
        <td>${escapeHtml(formatDate(u.createdAt))}</td>
      </tr>`).join('');

    res.send(adminPage('பதிவு செய்த மாணவர்கள்', `
      <h3 style="text-align:center;">மொத்த மாணவர்கள்: ${users.length}</h3>
      <div class="wrap">
        <table>
          <tr><th>#</th><th>பெயர்</th><th>Email</th><th>பதிவு செய்த தேதி</th></tr>
          ${rows}
        </table>
      </div>`));
  } catch (err) {
    console.log(err);
    res.status(500).send('பிழை ஏற்பட்டது');
  }
});

// ---------- Database இணைத்து Server தொடங்குவது ----------
mongoose.connect(MONGODB_URI)
  .then(() => {
    console.log('Database இணைக்கப்பட்டது ✅');
    app.listen(PORT, () => {
      console.log('Server is running on port ' + PORT);
    });
  })
  .catch(err => {
    console.log('Database இணைப்பு தோல்வி:', err.message);
    process.exit(1);
  });