const express = require('express');
const validator = require('validator');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const winston = require('winston');
const rateLimit = require('express-rate-limit');
const cors = require('cors');

const JWT_SECRET = 'my-secret-key';
const API_KEY = 'my-api-key-12345';

const app = express();
app.use(express.json());

// -------------------- SECURITY HEADERS (CSP + HSTS) [TASK 3] --------------------
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],       // only load resources from same origin
        scriptSrc: ["'self'"],        // no inline scripts, no external scripts
        styleSrc: ["'self'"],         // no external stylesheets
        objectSrc: ["'none'"],        // block Flash and plugins completely
        upgradeInsecureRequests: [],  // auto upgrade HTTP links to HTTPS
      },
    },
    hsts: {
      maxAge: 31536000,         // 1 year in seconds
      includeSubDomains: true,  // apply to subdomains too
      preload: true
    }
  })
);

// -------------------- CORS [TASK 2b] --------------------
app.use(cors({
  origin: ['http://localhost:3000', 'http://localhost:4000'],
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'Authorization', 'x-api-key']
}));

// -------------------- LOGGER --------------------
const logger = winston.createLogger({
  transports: [
    new winston.transports.Console(),
    new winston.transports.File({ filename: 'security.log' })
  ]
});
logger.info('Server started');

// -------------------- IN-MEMORY DATABASE --------------------
const users = [];

// -------------------- INTRUSION DETECTION [TASK 1] --------------------
const loginAttempts = {}; // tracks failed logins per email: { email -> { count, blockedUntil } }

function isBlocked(email) {
  const record = loginAttempts[email];
  if (!record) return false;
  if (record.blockedUntil && Date.now() < record.blockedUntil) {
    return true;
  }
  return false;
}

function recordFailedAttempt(email) {
  if (!loginAttempts[email]) {
    loginAttempts[email] = { count: 0, blockedUntil: null };
  }
  loginAttempts[email].count += 1;
  logger.warn(`Failed login attempt #${loginAttempts[email].count} for: ${email}`);

  if (loginAttempts[email].count >= 5) {
    loginAttempts[email].blockedUntil = Date.now() + 15 * 60 * 1000;
    logger.warn(`INTRUSION ALERT: ${email} blocked for 15 minutes after 5 failed attempts`);
  }
}

function resetAttempts(email) {
  delete loginAttempts[email];
}

// -------------------- RATE LIMITING [TASK 2a] --------------------
const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100,
  message: 'Too many requests from this IP, try again later'
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: 'Too many auth attempts, try again after 15 minutes'
});

app.use(globalLimiter); // applies to ALL routes

// -------------------- API KEY MIDDLEWARE [TASK 2c] --------------------
function requireApiKey(req, res, next) {
  const key = req.headers['x-api-key'];
  if (!key || key !== API_KEY) {
    logger.warn(`Invalid API key attempt from IP: ${req.ip}`);
    return res.status(401).json({ error: 'Invalid or missing API key' });
  }
  next();
}

// -------------------- JWT MIDDLEWARE --------------------
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).send('Access denied: no token provided');
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (err) {
    logger.warn('Invalid token used');
    return res.status(403).send('Invalid or expired token');
  }
}

// -------------------- SIGNUP --------------------
app.post('/signup', authLimiter, async (req, res) => {
  const { email, password } = req.body;
  logger.info(`Signup attempt: ${email}`);

  if (!validator.isEmail(email)) {
    logger.warn(`Invalid email: ${email}`);
    return res.status(400).send('Invalid email address');
  }
  if (!validator.isLength(password, { min: 6 })) {
    logger.warn(`Weak password for: ${email}`);
    return res.status(400).send('Password must be at least 6 characters');
  }
  const existing = users.find(u => u.email === email);
  if (existing) {
    logger.warn(`Duplicate signup: ${email}`);
    return res.status(400).send('Email already registered');
  }

  const hashedPassword = await bcrypt.hash(password, 10);
  const user = { id: users.length + 1, email, password: hashedPassword };
  users.push(user);
  logger.info(`New user registered: ${email}`);

  const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '1h' });
  res.status(201).json({ message: 'Account created successfully', token });
});

// -------------------- LOGIN (with Intrusion Detection) [TASK 1] --------------------
app.post('/login', authLimiter, async (req, res) => {
  const { email, password } = req.body;
  logger.info(`Login attempt: ${email}`);

  if (isBlocked(email)) {
    logger.warn(`Blocked login attempt for: ${email}`);
    return res.status(429).send('Account temporarily locked. Try again in 15 minutes.');
  }

  const user = users.find(u => u.email === email);
  if (!user) {
    recordFailedAttempt(email);
    return res.status(401).send('Invalid email or password');
  }

  const match = await bcrypt.compare(password, user.password);
  if (!match) {
    recordFailedAttempt(email);
    return res.status(401).send('Invalid email or password');
  }

  resetAttempts(email);
  logger.info(`Login successful: ${email}`);
  const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '1h' });
  res.json({ message: 'Logged in successfully', token });
});

// -------------------- PROTECTED ROUTE (JWT) --------------------
app.get('/profile', authenticateToken, (req, res) => {
  const user = users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).send('User not found');
  res.json({ id: user.id, email: user.email });
});

// -------------------- ADMIN ROUTE (API Key protected) [TASK 2c] --------------------
app.get('/show-users', requireApiKey, (req, res) => {
  const safeUsers = users.map(({ password, ...rest }) => rest);
  res.json(safeUsers);
});

// -------------------- START --------------------
app.listen(4000, () => {
  console.log('App running on http://localhost:4000');
});