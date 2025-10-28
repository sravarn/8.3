const express = require('express');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');

const app = express();
app.use(bodyParser.json());

// Secret key for JWT
const SECRET_KEY = 'mysecretkey';

// Hardcoded users (for demo)
const users = [
  { username: 'admin', password: 'admin123', role: 'Admin' },
  { username: 'mod', password: 'mod123', role: 'Moderator' },
  { username: 'user', password: 'user123', role: 'User' }
];

// -----------------------------
// 1️⃣ Login Route - Issues JWT
// -----------------------------
app.post('/login', (req, res) => {
  const { username, password } = req.body;

  const foundUser = users.find(
    (u) => u.username === username && u.password === password
  );

  if (!foundUser) {
    return res.status(401).json({ message: 'Invalid username or password!' });
  }

  // Include role in token payload
  const token = jwt.sign(
    { username: foundUser.username, role: foundUser.role },
    SECRET_KEY,
    { expiresIn: '1h' }
  );

  res.json({
    message: 'Login successful!',
    token,
    role: foundUser.role
  });
});

// ------------------------------------
// 2️⃣ Middleware to Verify JWT Token
// ------------------------------------
function verifyToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(403).json({ message: 'Token missing!' });

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, SECRET_KEY);
    req.user = decoded; // store user info
    next();
  } catch (err) {
    return res.status(401).json({ message: 'Invalid or expired token!' });
  }
}

// ------------------------------------
// 3️⃣ Middleware to Check Role Access
// ------------------------------------
function authorizeRoles(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ message: 'User not authenticated!' });

    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        message: `Access denied: ${req.user.role} not allowed for this route.`
      });
    }
    next();
  };
}

// -----------------------------
// 4️⃣ Protected Role Routes
// -----------------------------

// Admin-only route
app.get('/admin', verifyToken, authorizeRoles('Admin'), (req, res) => {
  res.json({
    message: `Welcome Admin ${req.user.username}`,
    data: 'You have access to all administrative actions.'
  });
});

// Moderator-only route
app.get('/moderator', verifyToken, authorizeRoles('Moderator', 'Admin'), (req, res) => {
  res.json({
    message: `Welcome Moderator ${req.user.username}`,
    data: 'You can manage user content and moderate discussions.'
  });
});

// User route (accessible to all logged-in users)
app.get('/user', verifyToken, authorizeRoles('User', 'Moderator', 'Admin'), (req, res) => {
  res.json({
    message: `Welcome ${req.user.username}!`,
    data: 'This is your user profile area.'
  });
});

// Public route
app.get('/', (req, res) => {
  res.send('Public route: Use POST /login to get a token.');
});

// -----------------------------
// Start Server
// -----------------------------
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
