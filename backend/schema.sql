CREATE TABLE IF NOT EXISTS users(
  id TEXT PRIMARY KEY,
  login TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT DEFAULT 'user',
  subUntil INTEGER DEFAULT 0,
  hwid TEXT DEFAULT '',
  banned INTEGER DEFAULT 0,
  createdAt INTEGER,
  num INTEGER,
  uuid TEXT,
  balance REAL DEFAULT 0,
  tokenVersion INTEGER DEFAULT 1,
  lastDaily INTEGER DEFAULT 0,
  lastDailyIp TEXT DEFAULT '',
  avatar TEXT DEFAULT '',
  referredBy TEXT DEFAULT '',
  refRewarded INTEGER DEFAULT 0,
  lastChatAt INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS keys(
  code TEXT PRIMARY KEY,
  days INTEGER,
  createdAt INTEGER,
  createdBy TEXT,
  usedBy TEXT,
  usedAt INTEGER
);

CREATE TABLE IF NOT EXISTS orders(
  id TEXT PRIMARY KEY,
  userName TEXT,
  userId TEXT,
  productId TEXT,
  productName TEXT,
  days INTEGER,
  price INTEGER,
  promo TEXT DEFAULT '',
  status TEXT DEFAULT 'pending',
  createdAt INTEGER,
  paidAt INTEGER
);

CREATE TABLE IF NOT EXISTS logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  time INTEGER,
  type TEXT,
  text TEXT,
  user TEXT
);

CREATE TABLE IF NOT EXISTS settings(
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS configs(
  id TEXT PRIMARY KEY,
  sellerId TEXT,
  seller TEXT,
  title TEXT,
  descr TEXT,
  text TEXT,
  price REAL DEFAULT 0,
  fname TEXT DEFAULT '',
  cover TEXT DEFAULT '',
  sales INTEGER DEFAULT 0,
  createdAt INTEGER
);

CREATE TABLE IF NOT EXISTS config_sales(
  configId TEXT,
  buyerId TEXT,
  at INTEGER,
  UNIQUE(configId, buyerId)
);

CREATE TABLE IF NOT EXISTS config_shots(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  configId TEXT,
  img TEXT
);

CREATE TABLE IF NOT EXISTS crystal_pay(
  invoice TEXT PRIMARY KEY,
  orderId TEXT
);

CREATE TABLE IF NOT EXISTS cryptobot_pay(
  invoice TEXT PRIMARY KEY,
  orderId TEXT
);

CREATE TABLE IF NOT EXISTS promos(
  code TEXT PRIMARY KEY,
  kind TEXT,
  value REAL,
  maxUses INTEGER,
  used INTEGER DEFAULT 0,
  active INTEGER DEFAULT 1,
  createdAt INTEGER
);

CREATE TABLE IF NOT EXISTS promo_uses(
  code TEXT,
  userId TEXT,
  at INTEGER,
  UNIQUE(code, userId)
);

CREATE TABLE IF NOT EXISTS tickets(
  id TEXT PRIMARY KEY,
  userId TEXT,
  user TEXT,
  subject TEXT,
  status TEXT DEFAULT 'open',
  createdAt INTEGER,
  updatedAt INTEGER
);

CREATE TABLE IF NOT EXISTS ticket_msgs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ticketId TEXT,
  userId TEXT,
  user TEXT,
  role TEXT,
  text TEXT,
  img TEXT,
  time INTEGER
);

CREATE TABLE IF NOT EXISTS txns(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  userId TEXT,
  amount REAL,
  reason TEXT,
  time INTEGER
);

CREATE TABLE IF NOT EXISTS dm_msgs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  senderId TEXT NOT NULL,
  recipientId TEXT NOT NULL,
  body TEXT NOT NULL,
  createdAt INTEGER NOT NULL,
  readAt INTEGER
);

CREATE TABLE IF NOT EXISTS chat_msgs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  userId TEXT NOT NULL,
  login TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  body TEXT,
  voice TEXT,
  voiceSeconds INTEGER DEFAULT 0,
  createdAt INTEGER NOT NULL,
  pinned INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_dm_pair ON dm_msgs(senderId, recipientId, id);
CREATE INDEX IF NOT EXISTS idx_dm_unread ON dm_msgs(recipientId, senderId, readAt);
CREATE INDEX IF NOT EXISTS idx_chat_msgs_id ON chat_msgs(id);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status, id);
CREATE INDEX IF NOT EXISTS idx_users_login ON users(login);
CREATE INDEX IF NOT EXISTS idx_users_uuid ON users(uuid);
