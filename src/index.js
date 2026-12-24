import { createHmac, randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCallback);

const pageSize = 10;
const maxJsonBytes = 10 * 1024 * 1024;
const sessionLifetimeSeconds = 7 * 24 * 60 * 60;

const secureHeaders = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self' https://images.unsplash.com https://www.google.com https://www.youtube-nocookie.com https://yokanavi.com https://www.ohorikouen.jp; img-src 'self' https://images.unsplash.com data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-src https://www.youtube-nocookie.com; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
};

function jsonResponse(data, status = 200, headers = {}) {
  const body = JSON.stringify(data);
  return new Response(body, {
    status,
    headers: {
      ...secureHeaders,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...headers,
    },
  });
}

function errorResponse(message, status = 400, headers = {}) {
  return jsonResponse({ error: message }, status, headers);
}

function signPayload(payload, secret) {
  return createHmac('sha256', secret).update(payload).digest('base64url');
}

function constantTimeTextEqual(left, right) {
  const leftBuffer = Buffer.from(String(left));
  const rightBuffer = Buffer.from(String(right));
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}

function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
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

function cookieString(name, value, maxAge, isSecure = true) {
  return `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAge}; SameSite=Lax; HttpOnly${isSecure ? '; Secure' : ''}`;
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

async function findSessionUser(request, db, sessionSecret) {
  if (!sessionSecret) return null;
  const cookieHeader = request.headers.get('Cookie');
  const token = parseCookies(cookieHeader).fukuoka_session;
  if (!token || !/^[a-f0-9]{64}\.[A-Za-z0-9_-]{43}$/.test(token)) return null;

  const [sessionId, signature] = token.split('.');
  if (!constantTimeTextEqual(signature, signPayload(sessionId, sessionSecret))) return null;

  const tokenHash = createHmac('sha256', sessionSecret).update(token).digest('hex');
  const row = await db.prepare(`
    SELECT users.id, users.email, users.nickname, users.created_at, sessions.expires_at
    FROM sessions JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
  `).bind(tokenHash).first();

  if (!row) return null;
  if (row.expires_at <= Date.now()) {
    await db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
    return null;
  }
  return {
    id: row.id,
    email: row.email,
    nickname: row.nickname,
  };
}

async function issueSession(db, sessionSecret, userId) {
  const sessionId = randomBytes(32).toString('hex');
  const sessionToken = `${sessionId}.${signPayload(sessionId, sessionSecret)}`;
  const tokenHash = createHmac('sha256', sessionSecret).update(sessionToken).digest('hex');

  await db.prepare('DELETE FROM sessions WHERE expires_at <= ?').bind(Date.now()).run();
  await db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .bind(tokenHash, userId, Date.now() + sessionLifetimeSeconds * 1000).run();

  return cookieString('fukuoka_session', sessionToken, sessionLifetimeSeconds, true);
}

function parseId(value) {
  if (!/^\d{1,12}$/.test(value || '')) return null;
  const id = Number(value);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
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

async function readJson(request) {
  try {
    const text = await request.text();
    if (text.length > maxJsonBytes) {
      const error = new Error('요청 내용이 너무 큽니다.');
      error.status = 413;
      throw error;
    }
    return JSON.parse(text);
  } catch (err) {
    if (err.status) throw err;
    const error = new Error('요청 형식이 올바르지 않습니다.');
    error.status = 400;
    throw error;
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const db = env.DB;
    const sessionSecret = env.SESSION_SECRET || 'fukuoka-travel-board-session-secret-2026';

    try {
      // API routing
      if (url.pathname.startsWith('/api/') || url.pathname === '/auth/logout') {
        const method = request.method;

        // 1. Auth: Me / Config
        if ((url.pathname === '/api/auth/me' || url.pathname === '/api/auth/config') && method === 'GET') {
          const user = await findSessionUser(request, db, sessionSecret);
          return jsonResponse({
            user: user ? { id: user.id, email: user.email, nickname: user.nickname } : null,
          });
        }

        // 2. Auth: Register
        if (url.pathname === '/api/auth/register' && method === 'POST') {
          const data = await readJson(request);
          const email = typeof data.email === 'string' ? data.email.trim().toLowerCase() : '';
          const password = typeof data.password === 'string' ? data.password : '';
          const nickname = typeof data.nickname === 'string' ? data.nickname.trim() : '';

          if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
            return errorResponse('올바른 이메일 주소를 입력해 주세요.', 400);
          }
          if (password.length < 4 || password.length > 72) {
            return errorResponse('비밀번호는 4자 이상 72자 이하로 입력해 주세요.', 400);
          }
          if (!nickname || nickname.length > 30) {
            return errorResponse('닉네임은 1자 이상 30자 이하로 입력해 주세요.', 400);
          }

          const existing = await db.prepare('SELECT id FROM users WHERE lower(email) = lower(?)').bind(email).first();
          if (existing) {
            return errorResponse('이미 가입된 이메일 주소입니다.', 409);
          }

          const credentials = await makePasswordHash(password);
          const inserted = await db.prepare(`
            INSERT INTO users (email, password_salt, password_hash, nickname)
            VALUES (?, ?, ?, ?)
            RETURNING id
          `).bind(email, credentials.salt, credentials.hash, nickname).first();

          const newUserId = inserted.id;
          const cookie = await issueSession(db, sessionSecret, newUserId);

          return jsonResponse(
            { ok: true, user: { id: newUserId, email, nickname } },
            201,
            { 'Set-Cookie': cookie }
          );
        }

        // 3. Auth: Login
        if (url.pathname === '/api/auth/login' && method === 'POST') {
          const data = await readJson(request);
          const email = typeof data.email === 'string' ? data.email.trim().toLowerCase() : '';
          const password = typeof data.password === 'string' ? data.password : '';

          if (!email || !password) {
            return errorResponse('이메일과 비밀번호를 모두 입력해 주세요.', 400);
          }

          const user = await db.prepare('SELECT id, email, password_salt, password_hash, nickname FROM users WHERE lower(email) = lower(?)').bind(email).first();
          if (!user || !user.password_hash) {
            return errorResponse('이메일 또는 비밀번호가 올바르지 않습니다.', 401);
          }

          const valid = await verifyPassword(password, user.password_salt, user.password_hash);
          if (!valid) {
            return errorResponse('이메일 또는 비밀번호가 올바르지 않습니다.', 401);
          }

          const cookie = await issueSession(db, sessionSecret, user.id);
          return jsonResponse(
            { ok: true, user: { id: user.id, email: user.email, nickname: user.nickname } },
            200,
            { 'Set-Cookie': cookie }
          );
        }

        // 4. Auth: Logout
        if ((url.pathname === '/api/auth/logout' || url.pathname === '/auth/logout') && method === 'POST') {
          const cookieHeader = request.headers.get('Cookie');
          const token = parseCookies(cookieHeader).fukuoka_session;
          if (token && sessionSecret) {
            const tokenHash = createHmac('sha256', sessionSecret).update(token).digest('hex');
            await db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
          }
          const clearCookie = cookieString('fukuoka_session', '', 0, true);
          return jsonResponse({ ok: true }, 200, { 'Set-Cookie': clearCookie });
        }

        // 5. Comments: Create (로그인 없이도 이름만 입력해 작성 가능)
        if (url.pathname === '/api/comments' && method === 'POST') {
          const user = await findSessionUser(request, db, sessionSecret);
          const data = await readJson(request);
          const postId = parseId(String(data?.postId ?? ''));
          if (!postId) return errorResponse('게시글 번호가 올바르지 않습니다.', 400);
          if (typeof data.content !== 'string' || !data.content.trim() || data.content.trim().length > 2000) {
            return errorResponse('댓글은 1자 이상 2,000자 이하로 입력해 주세요.', 400);
          }

          let author;
          if (user) {
            author = user.nickname;
          } else {
            author = typeof data.author === 'string' ? data.author.trim() : '';
            if (!author || author.length > 30) {
              return errorResponse('작성자 이름을 1자 이상 30자 이하로 입력해 주세요.', 400);
            }
          }

          const postExists = await db.prepare('SELECT 1 FROM posts WHERE id = ?').bind(postId).first();
          if (!postExists) return errorResponse('게시글을 찾을 수 없습니다.', 404);

          const inserted = await db.prepare('INSERT INTO comments (post_id, user_id, author, content) VALUES (?, ?, ?, ?) RETURNING id')
            .bind(postId, user?.id || null, author, data.content.trim()).first();

          const comment = await db.prepare(`
            SELECT comments.id, comments.post_id, comments.user_id, comments.content, comments.created_at,
              COALESCE(NULLIF(comments.author, ''), users.nickname, '여행자') AS author
            FROM comments LEFT JOIN users ON users.id = comments.user_id
            WHERE comments.id = ?
          `).bind(inserted.id).first();

          return jsonResponse({ comment: publicComment(comment, user) }, 201);
        }

        // 6. Comments: Delete
        const commentMatch = url.pathname.match(/^\/api\/comments\/([^/]+)$/);
        if (commentMatch && method === 'DELETE') {
          const commentId = parseId(commentMatch[1]);
          if (!commentId) return errorResponse('댓글 번호가 올바르지 않습니다.', 400);

          const current = await db.prepare('SELECT id, user_id FROM comments WHERE id = ?').bind(commentId).first();
          if (!current) return errorResponse('댓글을 찾을 수 없습니다.', 404);

          const user = await findSessionUser(request, db, sessionSecret);
          if (current.user_id !== null) {
            if (!user || user.id !== current.user_id) {
              return errorResponse('내가 작성한 댓글만 삭제할 수 있습니다.', 403);
            }
          }

          await db.prepare('DELETE FROM comments WHERE id = ?').bind(commentId).run();
          return jsonResponse({ ok: true, id: commentId });
        }

        // 7. Comments: List
        const commentsMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/comments$/);
        if (commentsMatch && method === 'GET') {
          const postId = parseId(commentsMatch[1]);
          if (!postId) return errorResponse('게시글 번호가 올바르지 않습니다.', 400);

          const postExists = await db.prepare('SELECT 1 FROM posts WHERE id = ?').bind(postId).first();
          if (!postExists) return errorResponse('게시글을 찾을 수 없습니다.', 404);

          const user = await findSessionUser(request, db, sessionSecret);
          const { results: comments } = await db.prepare(`
            SELECT comments.id, comments.post_id, comments.user_id, comments.content, comments.created_at,
              COALESCE(NULLIF(comments.author, ''), users.nickname, '여행자') AS author
            FROM comments LEFT JOIN users ON users.id = comments.user_id
            WHERE comments.post_id = ? ORDER BY comments.id ASC LIMIT 200
          `).bind(postId).all();

          return jsonResponse({ comments: comments.map((comment) => publicComment(comment, user)) });
        }

        // 8. Posts: List
        if (url.pathname === '/api/posts' && method === 'GET') {
          const requestedPage = Number(url.searchParams.get('page') || '1');
          if (!Number.isSafeInteger(requestedPage) || requestedPage < 1 || requestedPage > 100000) {
            return errorResponse('페이지 번호가 올바르지 않습니다.', 400);
          }
          const countRow = await db.prepare('SELECT COUNT(*) AS count FROM posts').first();
          const total = countRow ? countRow.count : 0;
          const offset = (requestedPage - 1) * pageSize;
          const { results: rows } = await db.prepare(`
            SELECT id, title, author, content, created_at, updated_at, owner_user_id
            FROM posts ORDER BY id DESC LIMIT ? OFFSET ?
          `).bind(pageSize, offset).all();

          return jsonResponse({
            posts: rows.map((row) => ({ ...publicPost(row), preview: row.content.slice(0, 150) })),
            page: requestedPage,
            pageSize,
            total,
            totalPages: Math.max(1, Math.ceil(total / pageSize)),
          });
        }

        // 9. Posts: Create
        if (url.pathname === '/api/posts' && method === 'POST') {
          const user = await findSessionUser(request, db, sessionSecret);
          const data = await readJson(request);
          let author;

          if (user) {
            if (typeof data.title !== 'string' || !data.title.trim() || data.title.trim().length > 100) {
              return errorResponse('제목은 1자 이상 100자 이하로 입력해 주세요.', 400);
            }
            if (typeof data.content !== 'string' || !data.content.trim() || data.content.trim().length > 10000) {
              return errorResponse('내용은 1자 이상 10,000자 이하로 입력해 주세요.', 400);
            }
            author = user.nickname;
          } else {
            const validationError = validatePost(data);
            if (validationError) return errorResponse(validationError, 400);
            author = data.author.trim();
          }

          const inserted = await db.prepare(`
            INSERT INTO posts (title, author, password_salt, password_hash, content, owner_user_id)
            VALUES (?, ?, '', '', ?, ?)
            RETURNING id, title, author, content, created_at, updated_at, owner_user_id
          `).bind(
            data.title.trim(),
            author,
            data.content.trim(),
            user?.id || null
          ).first();

          return jsonResponse({ post: publicPost(inserted, true) }, 201);
        }

        // 10. Posts: Detail & Update
        const postMatch = url.pathname.match(/^\/api\/posts\/([^/]+)$/);
        if (postMatch) {
          const id = parseId(postMatch[1]);
          if (!id) return errorResponse('게시글 번호가 올바르지 않습니다.', 400);

          if (method === 'GET') {
            const row = await db.prepare('SELECT id, title, author, content, created_at, updated_at, owner_user_id FROM posts WHERE id = ?').bind(id).first();
            if (!row) return errorResponse('게시글을 찾을 수 없습니다.', 404);
            return jsonResponse({ post: publicPost(row, true) });
          }

          if (method === 'PUT') {
            const user = await findSessionUser(request, db, sessionSecret);
            const data = await readJson(request);
            const current = await db.prepare('SELECT id, title, author, content, owner_user_id FROM posts WHERE id = ?').bind(id).first();
            if (!current) return errorResponse('게시글을 찾을 수 없습니다.', 404);

            if (typeof data.title !== 'string' || !data.title.trim() || data.title.trim().length > 100) {
              return errorResponse('제목은 1자 이상 100자 이하로 입력해 주세요.', 400);
            }
            if (typeof data.content !== 'string' || !data.content.trim() || data.content.trim().length > 10000) {
              return errorResponse('내용은 1자 이상 10,000자 이하로 입력해 주세요.', 400);
            }

            let author;
            if (current.owner_user_id !== null) {
              if (!user || user.id !== current.owner_user_id) {
                return errorResponse('로그인한 작성자만 게시글을 수정할 수 있습니다.', 403);
              }
              author = user.nickname;
            } else {
              const validationError = validatePost(data);
              if (validationError) return errorResponse(validationError, 400);
              author = data.author.trim();
            }

            const updated = await db.prepare(`
              UPDATE posts SET title = ?, author = ?, content = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
              WHERE id = ?
              RETURNING id, title, author, content, created_at, updated_at, owner_user_id
            `).bind(data.title.trim(), author, data.content.trim(), id).first();

            return jsonResponse({ post: publicPost(updated, true) });
          }

          if (method === 'DELETE') {
            const current = await db.prepare('SELECT id, owner_user_id FROM posts WHERE id = ?').bind(id).first();
            if (!current) return errorResponse('게시글을 찾을 수 없습니다.', 404);

            const user = await findSessionUser(request, db, sessionSecret);

            if (current.owner_user_id !== null) {
              if (!user || user.id !== current.owner_user_id) {
                return errorResponse('로그인한 작성자만 게시글을 삭제할 수 있습니다.', 403);
              }
            }

            await db.prepare('DELETE FROM comments WHERE post_id = ?').bind(id).run();
            await db.prepare('DELETE FROM posts WHERE id = ?').bind(id).run();
            return jsonResponse({ ok: true, id });
          }
        }

        // 11. Moments: Photo Moments (List, Create, Delete)
        if (url.pathname === '/api/moments') {
          if (method === 'GET') {
            const result = await db.prepare(`
              SELECT m.id, m.image_data, m.caption, m.author, m.created_at, m.owner_user_id,
                (SELECT COUNT(*) FROM moment_comments mc WHERE mc.moment_id = m.id) AS comment_count
              FROM moments m
              ORDER BY m.created_at DESC, m.id DESC LIMIT 60
            `).all();
            const moments = (result.results || []).map(publicMoment);
            return jsonResponse({ moments });
          }

          if (method === 'POST') {
            const user = await findSessionUser(request, db, sessionSecret);
            const data = await readJson(request);
            let storedImageData = '';

            if (Array.isArray(data.images) && data.images.length > 0) {
              if (data.images.length > 10) {
                return errorResponse('사진은 한 번에 최대 10장까지 올릴 수 있습니다.', 400);
              }
              for (const img of data.images) {
                if (typeof img !== 'string' || img.length < 10) {
                  return errorResponse('올바르지 않은 사진 파일이 포함되어 있습니다.', 400);
                }
              }
              storedImageData = data.images.length === 1 ? data.images[0] : JSON.stringify(data.images);
            } else {
              const imageData = typeof data.imageData === 'string' ? data.imageData.trim() : '';
              if (!imageData || imageData.length < 10) {
                return errorResponse('사진을 선택해 주세요.', 400);
              }
              storedImageData = imageData;
            }

            if (storedImageData.length > 8000000) {
              return errorResponse('전체 사진 용량이 너무 큽니다. 사진 수를 줄이거나 다른 사진을 선택해 주세요.', 400);
            }

            const caption = typeof data.caption === 'string' ? data.caption.trim() : '';
            if (!caption || caption.length > 500) {
              return errorResponse('짧은 글은 1자 이상 500자 이하로 작성해 주세요.', 400);
            }

            let author;
            if (user) {
              author = user.nickname;
            } else {
              author = typeof data.author === 'string' && data.author.trim() ? data.author.trim() : '여행자';
              if (author.length > 50) return errorResponse('작성자는 50자 이하로 입력해 주세요.', 400);
            }

            const inserted = await db.prepare(`
              INSERT INTO moments (image_data, caption, author, owner_user_id)
              VALUES (?, ?, ?, ?)
              RETURNING id, image_data, caption, author, created_at, owner_user_id
            `).bind(storedImageData, caption, author, user?.id || null).first();

            return jsonResponse({ moment: publicMoment(inserted) }, 201);
          }
        }

        const momentMatch = url.pathname.match(/^\/api\/moments\/([^/]+)$/);
        if (momentMatch) {
          const id = parseId(momentMatch[1]);
          if (!id) return errorResponse('사진 번호가 올바르지 않습니다.', 400);

          if (method === 'DELETE') {
            const current = await db.prepare('SELECT id, owner_user_id FROM moments WHERE id = ?').bind(id).first();
            if (!current) return errorResponse('해당 사진을 찾을 수 없습니다.', 404);

            const user = await findSessionUser(request, db, sessionSecret);
            if (current.owner_user_id !== null) {
              if (!user || user.id !== current.owner_user_id) {
                return errorResponse('로그인한 작성자만 삭제할 수 있습니다.', 403);
              }
            }

            await db.prepare('DELETE FROM moment_comments WHERE moment_id = ?').bind(id).run();
            await db.prepare('DELETE FROM moments WHERE id = ?').bind(id).run();
            return jsonResponse({ ok: true, id });
          }
        }

        // 12. Moment Comments: List & Create
        const momentCommentsMatch = url.pathname.match(/^\/api\/moments\/([^/]+)\/comments$/);
        if (momentCommentsMatch) {
          const momentId = parseId(momentCommentsMatch[1]);
          if (!momentId) return errorResponse('사진 번호가 올바르지 않습니다.', 400);

          const momentExists = await db.prepare('SELECT 1 FROM moments WHERE id = ?').bind(momentId).first();
          if (!momentExists) return errorResponse('해당 사진을 찾을 수 없습니다.', 404);

          if (method === 'GET') {
            const user = await findSessionUser(request, db, sessionSecret);
            const { results: comments } = await db.prepare(`
              SELECT id, moment_id, user_id, author, content, created_at
              FROM moment_comments
              WHERE moment_id = ?
              ORDER BY id ASC LIMIT 200
            `).bind(momentId).all();
            return jsonResponse({
              comments: (comments || []).map((row) => publicMomentComment(row, user)),
            });
          }

          if (method === 'POST') {
            const user = await findSessionUser(request, db, sessionSecret);
            const data = await readJson(request);
            const content = typeof data.content === 'string' ? data.content.trim() : '';
            if (!content || content.length > 1000) {
              return errorResponse('댓글은 1자 이상 1,000자 이하로 입력해 주세요.', 400);
            }

            let author;
            if (user) {
              author = user.nickname;
            } else {
              author = typeof data.author === 'string' ? data.author.trim() : '';
              if (!author || author.length > 30) {
                return errorResponse('작성자 이름을 1자 이상 30자 이하로 입력해 주세요.', 400);
              }
            }

            const inserted = await db.prepare(`
              INSERT INTO moment_comments (moment_id, user_id, author, content)
              VALUES (?, ?, ?, ?)
              RETURNING id, moment_id, user_id, author, content, created_at
            `).bind(momentId, user?.id || null, author, content).first();

            return jsonResponse({ comment: publicMomentComment(inserted, user) }, 201);
          }
        }

        // 13. Moment Comments: Delete
        const momentCommentDeleteMatch = url.pathname.match(/^\/api\/moment-comments\/([^/]+)$/);
        if (momentCommentDeleteMatch && method === 'DELETE') {
          const commentId = parseId(momentCommentDeleteMatch[1]);
          if (!commentId) return errorResponse('댓글 번호가 올바르지 않습니다.', 400);

          const current = await db.prepare('SELECT id, moment_id, user_id FROM moment_comments WHERE id = ?').bind(commentId).first();
          if (!current) return errorResponse('댓글을 찾을 수 없습니다.', 404);

          const user = await findSessionUser(request, db, sessionSecret);
          if (current.user_id !== null) {
            if (!user || user.id !== current.user_id) {
              return errorResponse('내가 작성한 댓글만 삭제할 수 있습니다.', 403);
            }
          }

          await db.prepare('DELETE FROM moment_comments WHERE id = ?').bind(commentId).run();
          return jsonResponse({ ok: true, id: commentId, momentId: current.moment_id });
        }

        return errorResponse('요청한 기능을 찾을 수 없습니다.', 404);
      }

      // Static assets
      if (env.ASSETS) {
        const assetResponse = await env.ASSETS.fetch(request);
        if (assetResponse.status !== 404) {
          const newHeaders = new Headers(assetResponse.headers);
          for (const [k, v] of Object.entries(secureHeaders)) {
            newHeaders.set(k, v);
          }
          const contentType = newHeaders.get('Content-Type') || '';
          if (contentType.includes('text/html')) {
            newHeaders.set('Cache-Control', 'no-cache, no-store, must-revalidate');
            newHeaders.set('Pragma', 'no-cache');
            newHeaders.set('Expires', '0');
          }
          return new Response(assetResponse.body, {
            status: assetResponse.status,
            statusText: assetResponse.statusText,
            headers: newHeaders,
          });
        }
      }

      return errorResponse('페이지를 찾을 수 없습니다.', 404);
    } catch (err) {
      if (err.status) {
        return errorResponse(err.message, err.status);
      }
      console.error('Worker request failed:', err);
      return errorResponse('요청을 처리하지 못했습니다. 잠시 후 다시 시도해 주세요.', 500);
    }
  },
};
