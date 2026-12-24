import { createServer } from 'node:http';
import { readFile, mkdir } from 'node:fs/promises';
import { existsSync, readFileSync } from 'node:fs';
import { extname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHmac, randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { DatabaseSync } from 'node:sqlite';

const scrypt = promisify(scryptCallback);
const projectDir = fileURLToPath(new URL('.', import.meta.url));
const dataDir = resolve(projectDir, 'data');
const dbPath = resolve(dataDir, 'travel-board.sqlite');

function loadEnvFile() {
  const envPath = resolve(projectDir, '.env');
  if (!existsSync(envPath)) return;
  for (const line of readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const match = line.match(/^\s*(?:export\s+)?([A-Z_][A-Z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!match || process.env[match[1]]) continue;
    let value = match[2];
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    process.env[match[1]] = value;
  }
}

loadEnvFile();
const host = process.env.HOST || '127.0.0.1';
const port = Number(process.env.PORT || 3000);
const pageSize = 10;
const maxJsonBytes = 10 * 1024 * 1024;
const sessionLifetimeSeconds = 7 * 24 * 60 * 60;
const sessionSecret = process.env.SESSION_SECRET || 'fukuoka-travel-board-session-secret-2026';

const secureHeaders = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self' https://images.unsplash.com https://www.google.com https://www.youtube-nocookie.com https://yokanavi.com https://www.ohorikouen.jp; img-src 'self' https://images.unsplash.com data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-src https://www.youtube-nocookie.com; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
};

await mkdir(dataDir, { recursive: true });
const db = new DatabaseSync(dbPath);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    nickname TEXT NOT NULL CHECK(length(nickname) BETWEEN 1 AND 30),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
  );
  CREATE INDEX IF NOT EXISTS users_email ON users(email);

  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
  );
  CREATE INDEX IF NOT EXISTS sessions_expires_at ON sessions(expires_at);

  CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 100),
    author TEXT NOT NULL CHECK(length(author) BETWEEN 1 AND 30),
    password_salt TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL CHECK(length(content) BETWEEN 1 AND 10000),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    owner_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL
  );
  CREATE INDEX IF NOT EXISTS posts_created_at_id ON posts(created_at DESC, id DESC);

  CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    author TEXT NOT NULL CHECK(length(author) BETWEEN 1 AND 30),
    content TEXT NOT NULL CHECK(length(content) BETWEEN 1 AND 2000),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
  );
  CREATE INDEX IF NOT EXISTS comments_post_id_created_at ON comments(post_id, id);

  CREATE TABLE IF NOT EXISTS moments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    image_data TEXT NOT NULL,
    caption TEXT NOT NULL CHECK(length(caption) BETWEEN 1 AND 500),
    author TEXT NOT NULL CHECK(length(author) BETWEEN 1 AND 50),
    owner_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
  );
  CREATE INDEX IF NOT EXISTS moments_created_at_id ON moments(created_at DESC, id DESC);

  CREATE TABLE IF NOT EXISTS moment_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    moment_id INTEGER NOT NULL REFERENCES moments(id) ON DELETE CASCADE,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    author TEXT NOT NULL CHECK(length(author) BETWEEN 1 AND 30),
    content TEXT NOT NULL CHECK(length(content) BETWEEN 1 AND 1000),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
  );
  CREATE INDEX IF NOT EXISTS moment_comments_moment_id_id ON moment_comments(moment_id, id);
`);

// Migration for existing tables
const userColumns = new Set(db.prepare('PRAGMA table_info(users)').all().map((column) => column.name));
if (!userColumns.has('nickname') || !userColumns.has('password_salt') || userColumns.has('google_sub')) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users_migration (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      password_salt TEXT NOT NULL DEFAULT '',
      password_hash TEXT NOT NULL DEFAULT '',
      nickname TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );
    INSERT OR IGNORE INTO users_migration (id, email, nickname, created_at, updated_at)
      SELECT id, email, COALESCE(display_name, '사용자'), created_at, updated_at FROM users;
    DROP TABLE users;
    ALTER TABLE users_migration RENAME TO users;
    CREATE INDEX IF NOT EXISTS users_email ON users(email);
  `);
}

const postColumns = new Set(db.prepare('PRAGMA table_info(posts)').all().map((column) => column.name));
if (!postColumns.has('owner_user_id')) {
  db.exec('ALTER TABLE posts ADD COLUMN owner_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL');
}
for (const col of ['password_salt', 'password_hash']) {
  if (!postColumns.has(col)) {
    db.exec(`ALTER TABLE posts ADD COLUMN ${col} TEXT NOT NULL DEFAULT ''`);
  }
}

const commentColumns = new Set(db.prepare('PRAGMA table_info(comments)').all().map((column) => column.name));
if (!commentColumns.has('author')) {
  db.exec(`
    CREATE TABLE comments_migration (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
      user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      author TEXT NOT NULL CHECK(length(author) BETWEEN 1 AND 30),
      content TEXT NOT NULL CHECK(length(content) BETWEEN 1 AND 2000),
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );
    INSERT INTO comments_migration (id, post_id, user_id, author, content, created_at, updated_at)
      SELECT c.id, c.post_id, c.user_id, COALESCE(u.nickname, '여행자'), c.content, c.created_at, c.updated_at
      FROM comments c LEFT JOIN users u ON u.id = c.user_id;
    DROP TABLE comments;
    ALTER TABLE comments_migration RENAME TO comments;
    CREATE INDEX IF NOT EXISTS comments_post_id_created_at ON comments(post_id, id);
  `);
}

function sendJson(response, status, payload) {
  const body = JSON.stringify(payload);
  response.writeHead(status, {
    ...secureHeaders,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  response.end(body);
}

function sendError(response, status, message) {
  sendJson(response, status, { error: message });
}

function signPayload(payload) {
  return createHmac('sha256', sessionSecret).update(payload).digest('base64url');
}

function constantTimeTextEqual(left, right) {
  const leftBuffer = Buffer.from(String(left));
  const rightBuffer = Buffer.from(String(right));
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}

function parseCookies(request) {
  const cookies = {};
  for (const part of (request.headers.cookie || '').split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;
    const name = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();
    try {
      cookies[name] = decodeURIComponent(value);
    } catch {
      cookies[name] = '';
    }
  }
  return cookies;
}

function cookieOptions(maxAge, httpOnly = true) {
  const secure = process.env.COOKIE_SECURE === 'true';
  return `Path=/; Max-Age=${maxAge}; SameSite=Lax${httpOnly ? '; HttpOnly' : ''}${secure ? '; Secure' : ''}`;
}

function setCookie(response, name, value, maxAge, httpOnly = true) {
  response.setHeader('Set-Cookie', `${name}=${encodeURIComponent(value)}; ${cookieOptions(maxAge, httpOnly)}`);
}

function clearCookie(response, name, httpOnly = true) {
  setCookie(response, name, '', 0, httpOnly);
}

function issueSession(response, userId) {
  const sessionId = randomBytes(32).toString('hex');
  const sessionToken = `${sessionId}.${signPayload(sessionId)}`;
  const tokenHash = createHmac('sha256', sessionSecret).update(sessionToken).digest('hex');
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now());
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)').run(
    tokenHash,
    userId,
    Date.now() + sessionLifetimeSeconds * 1000,
  );
  setCookie(response, 'fukuoka_session', sessionToken, sessionLifetimeSeconds);
  return sessionToken;
}

async function findSessionUser(request) {
  if (!sessionSecret) return null;
  const token = parseCookies(request).fukuoka_session;
  if (!token || !/^[a-f0-9]{64}\.[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const [sessionId, signature] = token.split('.');
  if (!constantTimeTextEqual(signature, signPayload(sessionId))) return null;
  const tokenHash = createHmac('sha256', sessionSecret).update(token).digest('hex');
  const row = db.prepare(`
    SELECT users.id, users.email, users.nickname, users.created_at, sessions.expires_at
    FROM sessions JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
  `).get(tokenHash);
  if (!row) return null;
  if (row.expires_at <= Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    return null;
  }
  return {
    id: row.id,
    email: row.email,
    nickname: row.nickname,
  };
}

async function readJson(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > maxJsonBytes) {
      const error = new Error('요청 내용이 너무 큽니다.');
      error.status = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    const error = new Error('요청 형식이 올바르지 않습니다.');
    error.status = 400;
    throw error;
  }
}

function validatePost(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    return '게시글 정보를 확인해 주세요.';
  }
  if (typeof data.title !== 'string' || !data.title.trim() || data.title.trim().length > 100) {
    return '제목은 1자 이상 100자 이하로 입력해 주세요.';
  }
  if (typeof data.author !== 'string' || !data.author.trim() || data.author.trim().length > 30) {
    return '작성자는 1자 이상 30자 이하로 입력해 주세요.';
  }
  if (typeof data.content !== 'string' || !data.content.trim() || data.content.trim().length > 10000) {
    return '내용은 1자 이상 10,000자 이하로 입력해 주세요.';
  }
  return null;
}

async function makePasswordHash(password, saltHex = randomBytes(16).toString('hex')) {
  const hash = await scrypt(password, Buffer.from(saltHex, 'hex'), 64);
  return { salt: saltHex, hash: hash.toString('hex') };
}

async function verifyPassword(password, saltHex, hashHex) {
  if (!saltHex || !hashHex) return false;
  try {
    const supplied = await scrypt(password, Buffer.from(saltHex, 'hex'), 64);
    const expected = Buffer.from(hashHex, 'hex');
    return supplied.length === expected.length && timingSafeEqual(supplied, expected);
  } catch {
    return false;
  }
}

function publicPost(row, includeContent = false) {
  const result = {
    id: row.id,
    title: row.title,
    author: row.author,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    ownerUserId: row.owner_user_id ?? null,
  };
  if (includeContent) result.content = row.content;
  return result;
}

function publicComment(row, currentUser) {
  const ownerUserId = row.user_id ?? null;
  return {
    id: row.id,
    postId: row.post_id,
    content: row.content,
    createdAt: row.created_at,
    author: row.author || row.nickname || '여행자',
    isMine: ownerUserId === null || Boolean(currentUser && currentUser.id === ownerUserId),
  };
}

function publicMoment(row) {
  let images = [];
  let primary = '';
  if (typeof row.image_data === 'string' && row.image_data.startsWith('[')) {
    try {
      images = JSON.parse(row.image_data);
      primary = images[0] || '';
    } catch {
      primary = row.image_data;
      images = [row.image_data];
    }
  } else {
    primary = row.image_data;
    images = [row.image_data];
  }
  return {
    id: row.id,
    imageData: primary,
    images,
    caption: row.caption,
    author: row.author,
    createdAt: row.created_at,
    ownerUserId: row.owner_user_id ?? null,
    commentCount: Number(row.comment_count ?? 0),
  };
}

function publicMomentComment(row, currentUser) {
  const ownerUserId = row.user_id ?? null;
  return {
    id: row.id,
    momentId: row.moment_id,
    author: row.author,
    content: row.content,
    createdAt: row.created_at,
    ownerUserId,
    canDelete: ownerUserId === null || Boolean(currentUser && currentUser.id === ownerUserId),
  };
}

function parseId(value) {
  if (!/^\d{1,12}$/.test(value || '')) return null;
  const id = Number(value);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

async function handleApi(request, response, url) {
  const path = url.pathname;

  // 1. Auth: Get current session user
  if ((path === '/api/auth/me' || path === '/api/auth/config') && request.method === 'GET') {
    const user = await findSessionUser(request);
    return sendJson(response, 200, {
      user: user ? { id: user.id, email: user.email, nickname: user.nickname } : null,
    });
  }

  // 2. Auth: Register (email, password, nickname)
  if (path === '/api/auth/register' && request.method === 'POST') {
    const data = await readJson(request);
    const email = typeof data.email === 'string' ? data.email.trim().toLowerCase() : '';
    const password = typeof data.password === 'string' ? data.password : '';
    const nickname = typeof data.nickname === 'string' ? data.nickname.trim() : '';

    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
      return sendError(response, 400, '올바른 이메일 주소를 입력해 주세요.');
    }
    if (password.length < 4 || password.length > 72) {
      return sendError(response, 400, '비밀번호는 4자 이상 72자 이하로 입력해 주세요.');
    }
    if (!nickname || nickname.length > 30) {
      return sendError(response, 400, '닉네임은 1자 이상 30자 이하로 입력해 주세요.');
    }

    const existing = db.prepare('SELECT id FROM users WHERE lower(email) = lower(?)').get(email);
    if (existing) {
      return sendError(response, 409, '이미 가입된 이메일 주소입니다.');
    }

    const credentials = await makePasswordHash(password);
    const inserted = db.prepare(`
      INSERT INTO users (email, password_salt, password_hash, nickname)
      VALUES (?, ?, ?, ?)
    `).run(email, credentials.salt, credentials.hash, nickname);

    const newUserId = Number(inserted.lastInsertRowid);
    issueSession(response, newUserId);

    return sendJson(response, 201, {
      ok: true,
      user: { id: newUserId, email, nickname },
    });
  }

  // 3. Auth: Login (email, password)
  if (path === '/api/auth/login' && request.method === 'POST') {
    const data = await readJson(request);
    const email = typeof data.email === 'string' ? data.email.trim().toLowerCase() : '';
    const password = typeof data.password === 'string' ? data.password : '';

    if (!email || !password) {
      return sendError(response, 400, '이메일과 비밀번호를 모두 입력해 주세요.');
    }

    const user = db.prepare('SELECT id, email, password_salt, password_hash, nickname FROM users WHERE lower(email) = lower(?)').get(email);
    if (!user || !user.password_hash) {
      return sendError(response, 401, '이메일 또는 비밀번호가 올바르지 않습니다.');
    }

    const valid = await verifyPassword(password, user.password_salt, user.password_hash);
    if (!valid) {
      return sendError(response, 401, '이메일 또는 비밀번호가 올바르지 않습니다.');
    }

    issueSession(response, user.id);
    return sendJson(response, 200, {
      ok: true,
      user: { id: user.id, email: user.email, nickname: user.nickname },
    });
  }

  // 4. Auth: Logout
  if ((path === '/api/auth/logout' || path === '/auth/logout') && request.method === 'POST') {
    const token = parseCookies(request).fukuoka_session;
    if (token) {
      const tokenHash = createHmac('sha256', sessionSecret).update(token).digest('hex');
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    }
    clearCookie(response, 'fukuoka_session');
    return sendJson(response, 200, { ok: true });
  }

  // 5. Comments: Create (로그인 없이도 작성 가능)
  if (path === '/api/comments' && request.method === 'POST') {
    const user = await findSessionUser(request);
    const data = await readJson(request);
    const postId = parseId(String(data?.postId ?? ''));
    if (!postId) return sendError(response, 400, '게시글 번호가 올바르지 않습니다.');
    if (typeof data.content !== 'string' || !data.content.trim() || data.content.trim().length > 2000) {
      return sendError(response, 400, '댓글은 1자 이상 2,000자 이하로 입력해 주세요.');
    }
    let author;
    if (user) {
      author = user.nickname;
    } else {
      author = typeof data.author === 'string' ? data.author.trim() : '';
      if (!author || author.length > 30) {
        return sendError(response, 400, '작성자 이름을 1자 이상 30자 이하로 입력해 주세요.');
      }
    }
    if (!db.prepare('SELECT 1 FROM posts WHERE id = ?').get(postId)) {
      return sendError(response, 404, '게시글을 찾을 수 없습니다.');
    }
    const inserted = db.prepare('INSERT INTO comments (post_id, user_id, author, content) VALUES (?, ?, ?, ?)')
      .run(postId, user?.id || null, author, data.content.trim());
    const comment = db.prepare(`
      SELECT comments.id, comments.post_id, comments.user_id, comments.content, comments.created_at,
        COALESCE(NULLIF(comments.author, ''), users.nickname, '여행자') AS author
      FROM comments LEFT JOIN users ON users.id = comments.user_id
      WHERE comments.id = ?
    `).get(inserted.lastInsertRowid);
    return sendJson(response, 201, { comment: publicComment(comment, user) });
  }

  // 6. Comments: Delete
  const commentMatch = path.match(/^\/api\/comments\/([^/]+)$/);
  if (commentMatch && request.method === 'DELETE') {
    const commentId = parseId(commentMatch[1]);
    if (!commentId) return sendError(response, 400, '댓글 번호가 올바르지 않습니다.');
    const current = db.prepare('SELECT id, user_id FROM comments WHERE id = ?').get(commentId);
    if (!current) return sendError(response, 404, '댓글을 찾을 수 없습니다.');
    const user = await findSessionUser(request);
    if (current.user_id !== null) {
      if (!user || user.id !== current.user_id) {
        return sendError(response, 403, '내가 작성한 댓글만 삭제할 수 있습니다.');
      }
    }
    db.prepare('DELETE FROM comments WHERE id = ?').run(commentId);
    return sendJson(response, 200, { ok: true, id: commentId });
  }

  // 7. Comments: List
  const commentsMatch = path.match(/^\/api\/posts\/([^/]+)\/comments$/);
  if (commentsMatch && request.method === 'GET') {
    const postId = parseId(commentsMatch[1]);
    if (!postId) return sendError(response, 400, '게시글 번호가 올바르지 않습니다.');
    if (!db.prepare('SELECT 1 FROM posts WHERE id = ?').get(postId)) return sendError(response, 404, '게시글을 찾을 수 없습니다.');
    const user = await findSessionUser(request);
    const comments = db.prepare(`
      SELECT comments.id, comments.post_id, comments.user_id, comments.content, comments.created_at,
        COALESCE(NULLIF(comments.author, ''), users.nickname, '여행자') AS author
      FROM comments LEFT JOIN users ON users.id = comments.user_id
      WHERE comments.post_id = ? ORDER BY comments.id ASC LIMIT 200
    `).all(postId);
    return sendJson(response, 200, { comments: comments.map((comment) => publicComment(comment, user)) });
  }

  // 8. Posts: List
  if (path === '/api/posts' && request.method === 'GET') {
    const requestedPage = Number(url.searchParams.get('page') || '1');
    if (!Number.isSafeInteger(requestedPage) || requestedPage < 1 || requestedPage > 100000) {
      return sendError(response, 400, '페이지 번호가 올바르지 않습니다.');
    }
    const total = db.prepare('SELECT COUNT(*) AS count FROM posts').get().count;
    const offset = (requestedPage - 1) * pageSize;
    const rows = db.prepare(`
      SELECT id, title, author, content, created_at, updated_at, owner_user_id
      FROM posts ORDER BY id DESC LIMIT ? OFFSET ?
    `).all(pageSize, offset);
    return sendJson(response, 200, {
      posts: rows.map((row) => ({ ...publicPost(row), preview: row.content.slice(0, 150) })),
      page: requestedPage,
      pageSize,
      total,
      totalPages: Math.max(1, Math.ceil(total / pageSize)),
    });
  }

  // 9. Posts: Create
  if (path === '/api/posts' && request.method === 'POST') {
    const user = await findSessionUser(request);
    const data = await readJson(request);
    let author;
    if (user) {
      if (typeof data.title !== 'string' || !data.title.trim() || data.title.trim().length > 100) {
        return sendError(response, 400, '제목은 1자 이상 100자 이하로 입력해 주세요.');
      }
      if (typeof data.content !== 'string' || !data.content.trim() || data.content.trim().length > 10000) {
        return sendError(response, 400, '내용은 1자 이상 10,000자 이하로 입력해 주세요.');
      }
      author = user.nickname;
    } else {
      const validationError = validatePost(data);
      if (validationError) return sendError(response, 400, validationError);
      author = data.author.trim();
    }
    const inserted = db.prepare(`
      INSERT INTO posts (title, author, password_salt, password_hash, content, owner_user_id)
      VALUES (?, ?, '', '', ?, ?)
    `).run(data.title.trim(), author, data.content.trim(), user?.id || null);
    const post = db.prepare('SELECT id, title, author, content, created_at, updated_at, owner_user_id FROM posts WHERE id = ?').get(inserted.lastInsertRowid);
    return sendJson(response, 201, { post: publicPost(post, true) });
  }

  // 10. Posts: Detail & Update
  const postMatch = path.match(/^\/api\/posts\/([^/]+)$/);
  if (postMatch) {
    const id = parseId(postMatch[1]);
    if (!id) return sendError(response, 400, '게시글 번호가 올바르지 않습니다.');

    if (request.method === 'GET') {
      const row = db.prepare('SELECT id, title, author, content, created_at, updated_at, owner_user_id FROM posts WHERE id = ?').get(id);
      if (!row) return sendError(response, 404, '게시글을 찾을 수 없습니다.');
      return sendJson(response, 200, { post: publicPost(row, true) });
    }

    if (request.method === 'PUT') {
      const user = await findSessionUser(request);
      const data = await readJson(request);
      const current = db.prepare('SELECT id, title, author, content, owner_user_id FROM posts WHERE id = ?').get(id);
      if (!current) return sendError(response, 404, '게시글을 찾을 수 없습니다.');
      if (typeof data.title !== 'string' || !data.title.trim() || data.title.trim().length > 100) {
        return sendError(response, 400, '제목은 1자 이상 100자 이하로 입력해 주세요.');
      }
      if (typeof data.content !== 'string' || !data.content.trim() || data.content.trim().length > 10000) {
        return sendError(response, 400, '내용은 1자 이상 10,000자 이하로 입력해 주세요.');
      }
      let author;
      if (current.owner_user_id !== null) {
        if (!user || user.id !== current.owner_user_id) return sendError(response, 403, '로그인한 작성자만 게시글을 수정할 수 있습니다.');
        author = user.nickname;
      } else {
        const validationError = validatePost(data);
        if (validationError) return sendError(response, 400, validationError);
        author = data.author.trim();
      }
      db.prepare(`
        UPDATE posts SET title = ?, author = ?, content = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
        WHERE id = ?
      `).run(data.title.trim(), author, data.content.trim(), id);
      const updated = db.prepare('SELECT id, title, author, content, created_at, updated_at, owner_user_id FROM posts WHERE id = ?').get(id);
      return sendJson(response, 200, { post: publicPost(updated, true) });
    }

    if (request.method === 'DELETE') {
      const current = db.prepare('SELECT id, owner_user_id FROM posts WHERE id = ?').get(id);
      if (!current) return sendError(response, 404, '게시글을 찾을 수 없습니다.');

      const user = await findSessionUser(request);

      if (current.owner_user_id !== null) {
        if (!user || user.id !== current.owner_user_id) {
          return sendError(response, 403, '로그인한 작성자만 게시글을 삭제할 수 있습니다.');
        }
      }

      db.prepare('DELETE FROM comments WHERE post_id = ?').run(id);
      db.prepare('DELETE FROM posts WHERE id = ?').run(id);
      return sendJson(response, 200, { ok: true, id });
    }
  }

  // 11. Moments: Photo Moments (List, Create, Delete)
  if (path === '/api/moments') {
    if (request.method === 'GET') {
      const rows = db.prepare(`
        SELECT m.id, m.image_data, m.caption, m.author, m.created_at, m.owner_user_id,
          (SELECT COUNT(*) FROM moment_comments mc WHERE mc.moment_id = m.id) AS comment_count
        FROM moments m
        ORDER BY m.created_at DESC, m.id DESC LIMIT 60
      `).all();
      return sendJson(response, 200, { moments: rows.map(publicMoment) });
    }

    if (request.method === 'POST') {
      const user = await findSessionUser(request);
      const data = await readJson(request);
      let storedImageData = '';

      if (Array.isArray(data.images) && data.images.length > 0) {
        if (data.images.length > 10) {
          return sendError(response, 400, '사진은 한 번에 최대 10장까지 올릴 수 있습니다.');
        }
        for (const img of data.images) {
          if (typeof img !== 'string' || img.length < 10) {
            return sendError(response, 400, '올바르지 않은 사진 파일이 포함되어 있습니다.');
          }
        }
        storedImageData = data.images.length === 1 ? data.images[0] : JSON.stringify(data.images);
      } else {
        const imageData = typeof data.imageData === 'string' ? data.imageData.trim() : '';
        if (!imageData || imageData.length < 10) {
          return sendError(response, 400, '사진을 선택해 주세요.');
        }
        storedImageData = imageData;
      }

      if (storedImageData.length > 8000000) {
        return sendError(response, 400, '전체 사진 용량이 너무 큽니다. 사진 수를 줄이거나 다른 사진을 선택해 주세요.');
      }

      const caption = typeof data.caption === 'string' ? data.caption.trim() : '';
      if (!caption || caption.length > 500) {
        return sendError(response, 400, '짧은 글은 1자 이상 500자 이하로 작성해 주세요.');
      }

      let author;
      if (user) {
        author = user.nickname;
      } else {
        author = typeof data.author === 'string' && data.author.trim() ? data.author.trim() : '여행자';
        if (author.length > 50) return sendError(response, 400, '작성자는 50자 이하로 입력해 주세요.');
      }

      const inserted = db.prepare(`
        INSERT INTO moments (image_data, caption, author, owner_user_id)
        VALUES (?, ?, ?, ?)
      `).run(storedImageData, caption, author, user?.id || null);

      const row = db.prepare('SELECT id, image_data, caption, author, created_at, owner_user_id FROM moments WHERE id = ?').get(inserted.lastInsertRowid);
      return sendJson(response, 201, { moment: publicMoment(row) });
    }
  }

  const momentMatch = path.match(/^\/api\/moments\/([^/]+)$/);
  if (momentMatch) {
    const id = parseId(momentMatch[1]);
    if (!id) return sendError(response, 400, '사진 번호가 올바르지 않습니다.');

    if (request.method === 'DELETE') {
      const current = db.prepare('SELECT id, owner_user_id FROM moments WHERE id = ?').get(id);
      if (!current) return sendError(response, 404, '해당 사진을 찾을 수 없습니다.');

      const user = await findSessionUser(request);
      if (current.owner_user_id !== null) {
        if (!user || user.id !== current.owner_user_id) {
          return sendError(response, 403, '로그인한 작성자만 삭제할 수 있습니다.');
        }
      }

      db.prepare('DELETE FROM moment_comments WHERE moment_id = ?').run(id);
      db.prepare('DELETE FROM moments WHERE id = ?').run(id);
      return sendJson(response, 200, { ok: true, id });
    }
  }

  // 12. Moment Comments: List & Create
  const momentCommentsMatch = path.match(/^\/api\/moments\/([^/]+)\/comments$/);
  if (momentCommentsMatch) {
    const momentId = parseId(momentCommentsMatch[1]);
    if (!momentId) return sendError(response, 400, '사진 번호가 올바르지 않습니다.');
    if (!db.prepare('SELECT 1 FROM moments WHERE id = ?').get(momentId)) {
      return sendError(response, 404, '해당 사진을 찾을 수 없습니다.');
    }

    if (request.method === 'GET') {
      const user = await findSessionUser(request);
      const rows = db.prepare(`
        SELECT id, moment_id, user_id, author, content, created_at
        FROM moment_comments
        WHERE moment_id = ?
        ORDER BY id ASC LIMIT 200
      `).all(momentId);
      return sendJson(response, 200, { comments: rows.map((row) => publicMomentComment(row, user)) });
    }

    if (request.method === 'POST') {
      const user = await findSessionUser(request);
      const data = await readJson(request);
      const content = typeof data.content === 'string' ? data.content.trim() : '';
      if (!content || content.length > 1000) {
        return sendError(response, 400, '댓글은 1자 이상 1,000자 이하로 입력해 주세요.');
      }
      let author;
      if (user) {
        author = user.nickname;
      } else {
        author = typeof data.author === 'string' ? data.author.trim() : '';
        if (!author || author.length > 30) {
          return sendError(response, 400, '작성자 이름을 1자 이상 30자 이하로 입력해 주세요.');
        }
      }
      const inserted = db.prepare(`
        INSERT INTO moment_comments (moment_id, user_id, author, content)
        VALUES (?, ?, ?, ?)
      `).run(momentId, user?.id || null, author, content);
      const row = db.prepare('SELECT id, moment_id, user_id, author, content, created_at FROM moment_comments WHERE id = ?').get(inserted.lastInsertRowid);
      return sendJson(response, 201, { comment: publicMomentComment(row, user) });
    }
  }

  // 13. Moment Comments: Delete
  const momentCommentDeleteMatch = path.match(/^\/api\/moment-comments\/([^/]+)$/);
  if (momentCommentDeleteMatch && request.method === 'DELETE') {
    const commentId = parseId(momentCommentDeleteMatch[1]);
    if (!commentId) return sendError(response, 400, '댓글 번호가 올바르지 않습니다.');
    const current = db.prepare('SELECT id, moment_id, user_id FROM moment_comments WHERE id = ?').get(commentId);
    if (!current) return sendError(response, 404, '댓글을 찾을 수 없습니다.');

    const user = await findSessionUser(request);
    if (current.user_id !== null) {
      if (!user || user.id !== current.user_id) {
        return sendError(response, 403, '내가 작성한 댓글만 삭제할 수 있습니다.');
      }
    }
    db.prepare('DELETE FROM moment_comments WHERE id = ?').run(commentId);
    return sendJson(response, 200, { ok: true, id: commentId, momentId: current.moment_id });
  }

  return sendError(response, 404, '요청한 기능을 찾을 수 없습니다.');
}

function contentType(filePath) {
  const ext = extname(filePath).toLowerCase();
  return ({
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.png': 'image/png',
    '.svg': 'image/svg+xml',
    '.webp': 'image/webp',
    '.ico': 'image/x-icon',
  })[ext] || 'application/octet-stream';
}

async function serveStatic(response, pathname) {
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(pathname);
  } catch {
    return sendError(response, 400, '요청 경로가 올바르지 않습니다.');
  }
  const relativePath = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
  const filePath = resolve(projectDir, relativePath);
  const normalizedProjectDir = resolve(projectDir);
  const normalizedDataDir = resolve(dataDir);
  if (filePath !== normalizedProjectDir && !filePath.startsWith(normalizedProjectDir + sep)) {
    return sendError(response, 403, '파일에 접근할 수 없습니다.');
  }
  if (filePath === dbPath || filePath.startsWith(normalizedDataDir + sep) || relativePath.split(/[\\/]/).includes('.git')) {
    return sendError(response, 403, '파일에 접근할 수 없습니다.');
  }
  try {
    const body = await readFile(filePath);
    response.writeHead(200, {
      ...secureHeaders,
      'Content-Type': contentType(filePath),
      'Content-Length': body.length,
      'Cache-Control': filePath.endsWith('index.html') ? 'no-cache' : 'public, max-age=3600',
    });
    response.end(body);
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'EISDIR') return sendError(response, 404, '페이지를 찾을 수 없습니다.');
    throw error;
  }
}

const server = createServer(async (request, response) => {
  const url = new URL(request.url, `http://${request.headers.host || 'localhost'}`);
  try {
    if (url.pathname.startsWith('/api/')) {
      if (!['GET', 'POST', 'PUT', 'DELETE'].includes(request.method)) {
        response.setHeader('Allow', 'GET, POST, PUT, DELETE');
        return sendError(response, 405, '지원하지 않는 요청 방식입니다.');
      }
      if (request.method !== 'GET') {
        const origin = request.headers.origin;
        const allowedOrigins = [
          `http://${host}:${port}`,
          `http://localhost:${port}`,
          `http://127.0.0.1:${port}`,
        ];
        if (origin && !allowedOrigins.includes(origin)) {
          return sendError(response, 403, '요청 출처를 확인할 수 없습니다.');
        }
        const isBodyRequired = request.method !== 'DELETE' && !url.pathname.endsWith('/logout');
        if (isBodyRequired && request.headers['content-type']?.split(';')[0].trim() !== 'application/json') {
          return sendError(response, 415, 'JSON 형식으로 요청해 주세요.');
        }
      }
      return await handleApi(request, response, url);
    }

    if (request.method === 'POST' && (url.pathname === '/auth/logout' || url.pathname === '/api/auth/logout')) {
      return await handleApi(request, response, url);
    }

    if (request.method !== 'GET' && request.method !== 'HEAD') {
      response.setHeader('Allow', 'GET, HEAD');
      return sendError(response, 405, '지원하지 않는 요청 방식입니다.');
    }
    if (request.method === 'HEAD') {
      const filePath = resolve(projectDir, url.pathname === '/' ? 'index.html' : url.pathname.replace(/^\/+/, ''));
      if (!filePath.startsWith(projectDir + sep)) return sendError(response, 403, '파일에 접근할 수 없습니다.');
      const stat = await import('node:fs/promises').then(({ stat }) => stat(filePath));
      response.writeHead(200, { ...secureHeaders, 'Content-Type': contentType(filePath), 'Content-Length': stat.size });
      return response.end();
    }
    return await serveStatic(response, url.pathname);
  } catch (error) {
    if (error.status) return sendError(response, error.status, error.message);
    console.error('Request failed:', error);
    return sendError(response, 500, '요청을 처리하지 못했습니다. 잠시 후 다시 시도해 주세요.');
  }
});

server.on('error', (error) => {
  console.error('Server error:', error);
  db.close();
  process.exitCode = 1;
});

server.listen(port, host, () => {
  console.log(`Fukuoka travel board: http://${host}:${port}`);
  console.log(`SQLite database: ${dbPath}`);
  if (!existsSync(resolve(projectDir, 'index.html'))) {
    console.error('index.html was not found in the project folder.');
  }
});

function closeServer() {
  server.close(() => {
    db.close();
    process.exit(0);
  });
}
process.on('SIGINT', closeServer);
process.on('SIGTERM', closeServer);
