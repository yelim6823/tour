import { DatabaseSync } from 'node:sqlite';
import { writeFileSync } from 'node:fs';

const db = new DatabaseSync('data/travel-board.sqlite');

const users = db.prepare('SELECT * FROM users').all();
const posts = db.prepare('SELECT * FROM posts').all();
const comments = db.prepare('SELECT * FROM comments').all();

let sql = '';
for (const u of users) {
  sql += `INSERT OR IGNORE INTO users (id, email, password_salt, password_hash, nickname, created_at, updated_at) VALUES (${u.id}, ${JSON.stringify(u.email)}, ${JSON.stringify(u.password_salt)}, ${JSON.stringify(u.password_hash)}, ${JSON.stringify(u.nickname)}, ${JSON.stringify(u.created_at)}, ${JSON.stringify(u.updated_at)});\n`;
}
for (const p of posts) {
  sql += `INSERT OR IGNORE INTO posts (id, title, author, password_salt, password_hash, content, created_at, updated_at, owner_user_id) VALUES (${p.id}, ${JSON.stringify(p.title)}, ${JSON.stringify(p.author)}, ${JSON.stringify(p.password_salt)}, ${JSON.stringify(p.password_hash)}, ${JSON.stringify(p.content)}, ${JSON.stringify(p.created_at)}, ${JSON.stringify(p.updated_at)}, ${p.owner_user_id ?? 'NULL'});\n`;
}
for (const c of comments) {
  sql += `INSERT OR IGNORE INTO comments (id, post_id, user_id, content, created_at, updated_at) VALUES (${c.id}, ${c.post_id}, ${c.user_id}, ${JSON.stringify(c.content)}, ${JSON.stringify(c.created_at)}, ${JSON.stringify(c.updated_at)});\n`;
}

writeFileSync('seed.sql', sql, 'utf8');
console.log('Seed SQL generated. Contents:\n' + sql);
