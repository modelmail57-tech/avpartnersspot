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
// ---------- USER SIDE ----------

// அழகான செய்திப் பக்கம்
function msgPage(icon, title, text, href, linkText) {
  return `<!DOCTYPE html>
<html lang="ta">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${title} - AVpartnersspot</title>
  <link rel="icon" href="/images/logo.png">
  <link rel="stylesheet" href="/style.css">
</head>
<body class="auth">
  <div class="auth-card msg">
    <div class="msg-icon">${icon}</div>
    <h1>${title}</h1>
    <p class="auth-sub">${text}</p>
    <a href="${href}" class="auth-btn btn-link">${linkText}</a>
  </div>
</body>
</html>`;
}

app.post('/enquiry', async (req, res) => {
  const name = String(req.body.name || '').trim();
  const phone = String(req.body.phone || '').trim();
  const message = String(req.body.message || '').trim();

  if (name.length < 2 || !/^[0-9]{10}$/.test(phone) || message.length < 3) {
    return res.send(msgPage('⚠️', 'தகவல் சரியில்லை', 'பெயர், 10 இலக்க phone எண், செய்தி மூன்றையும் சரியாகக் கொடுங்கள்.', '/#enquiry', 'திரும்பிச் செல்ல'));
  }

  await Enquiry.create({ name, phone, message });
  res.send(msgPage('✅', 'நன்றி!', 'உங்கள் enquiry கிடைத்தது. விரைவில் தொடர்புகொள்வோம்.', '/', 'முகப்புப் பக்கத்துக்கு'));
});

app.post('/register', async (req, res) => {
  const name = String(req.body.name || '').trim();
  const cleanEmail = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  if (name.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail) || password.length < 6) {
    return res.send(msgPage('⚠️', 'தகவல் சரியில்லை', 'பெயர், சரியான email, குறைந்தது 6 எழுத்து password கொடுங்கள்.', '/register.html', 'திரும்பிச் செல்ல'));
  }

  const exists = await User.findOne({ email: cleanEmail });
  if (exists) {
    return res.send(msgPage('⚠️', 'ஏற்கனவே பதிவு உள்ளது', 'இந்த email ஏற்கனவே பதிவு செய்யப்பட்டுள்ளது.', '/login.html', 'Login செய்யுங்கள்'));
  }

  const hash = await bcrypt.hash(password, 10);
  await User.create({ name, email: cleanEmail, password: hash });

  res.send(msgPage('🎉', 'பதிவு வெற்றி!', 'உங்கள் கணக்கு தயார். இப்போது Login செய்யலாம்.', '/login.html', 'Login செய்யுங்கள்'));
});

app.post('/login', async (req, res) => {
  const user = await User.findOne({ email: req.body.email.trim().toLowerCase() });

  if (user && await bcrypt.compare(req.body.password, user.password)) {
    req.session.email = user.email;
    req.session.name = user.name;
    return res.redirect('/dashboard');
  }

  res.send(msgPage('❌', 'Login தவறு', 'Email அல்லது password தவறு.', '/login.html', 'மீண்டும் முயற்சி'));
});

app.get('/dashboard', (req, res) => {
  if (!req.session.email) {
    return res.redirect('/login.html');
  }

  res.send(`<!DOCTYPE html>
<html lang="ta">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Dashboard - AVpartnersspot</title>
  <link rel="icon" href="/images/logo.png">
  <link rel="stylesheet" href="/style.css">
</head>
<body class="dash">
  <nav class="dash-nav">
    <a href="/" class="dash-brand">
      <img src="/images/logo.png" alt="logo" onerror="this.style.display='none'">
      <span>AVpartnersspot</span>
    </a>
    <a href="/logout" class="dash-logout">Logout</a>
  </nav>

  <div class="dash-hero">
    <h1>வணக்கம், ${escapeHtml(req.session.name)}! 👋</h1>
    <p>உங்கள் கற்றல் பயணத்துக்கு வரவேற்கிறோம்.</p>
  </div>

  <main class="dash-main">
    <h2>எங்கள் வகுப்புகள்</h2>
    <div class="dash-cards">
      <div class="dc c1"><div class="ic">➗</div><h3>Maths</h3><small>Grade 6 - 11</small><div class="fee">Rs. 450</div></div>
      <div class="dc c2"><div class="ic">🔬</div><h3>Science</h3><small>Grade 6 - 11</small><div class="fee">Rs. 450</div></div>
      <div class="dc c3"><div class="ic">🔤</div><h3>English</h3><small>Grade 6 - 11</small><div class="fee">Rs. 450</div></div>
      <div class="dc c4"><div class="ic">💻</div><h3>ICT</h3><small>Grade 6 - 11</small><div class="fee">Rs. 450</div></div>
      <div class="dc c5"><div class="ic">📖</div><h3>Tamil</h3><small>Grade 6 - 11</small><div class="fee">Rs. 450</div></div>
    </div>

    <div class="dash-contact">
      <p>வகுப்பு நேரம் அறிய தொடர்புகொள்ளுங்கள்</p>
      <a href="tel:0776769256" class="dbtn call">📞 Call செய்ய</a>
      <a href="https://wa.me/94776769256" class="dbtn wa">💬 WhatsApp</a>
    </div>
  </main>
</body>
</html>`);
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