# 후쿠오카 여행 안내와 게시판 (우리들의 이야기)

## 준비 사항

- Node.js 24 이상 (`node:sqlite` 내장 기능 사용)
- npm 패키지 설치나 별도의 외부 DB 서버 없이 표준 라이브러리만으로 동작합니다.

## 실행 방법

PowerShell에서 프로젝트 폴더로 이동해 서버를 시작하세요.

```powershell
cd C:\Users\User\Desktop\page
node server.mjs
```

브라우저에서 <http://127.0.0.1:3000>으로 접속하면 여행 안내와 게시판을 사용할 수 있습니다.

## 주요 기능

### 1. 게시판 기능
- **게시글 목록 및 페이징**: 최신 글 순으로 10개씩 표시 및 페이지 이동
- **게시글 작성**: 제목(최대 100자), 작성자(최대 30자), 본문(최대 10,000자)
- **게시글 수정**: 
  - 비로그인 글: 작성 시 설정한 비밀번호 확인 후 수정
  - Google 로그인 글: 본인 계정 확인 후 비밀번호 없이 바로 수정

### 2. 댓글 기능
- 게시글 상세 모달창에서 댓글 목록 조회
- Google 로그인 후 댓글 작성 (최대 2,000자)
- 내가 작성한 댓글만 삭제 가능
- XSS 방지를 위한 안전한 텍스트 렌더링

### 3. Google 계정 로그인
- **간편 테스트 모드**: Google Cloud 설정 전에도 상단 또는 댓글창의 `Google로 로그인` 버튼을 클릭하면 테스트 계정으로 즉시 로그인되어 모든 기능을 바로 체험할 수 있습니다.
- **실제 Google Cloud OAuth 2.0 연동**:
  1. `.env.example` 파일을 복사하여 `.env` 생성
  2. [Google Cloud Console](https://console.cloud.google.com)에서 OAuth 2.0 클라이언트 ID 생성
  3. 승인된 리디렉션 URI에 `http://localhost:3000/auth/google/callback` 추가
  4. `.env` 파일에 `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `SESSION_SECRET` 입력 후 서버 재시작

## SQLite 데이터베이스 및 API

데이터베이스는 `data/travel-board.sqlite`에 자동 생성됩니다.

- `GET /api/auth/config` — 로그인 설정 및 현재 세션 사용자 확인
- `GET /auth/google` — Google 로그인 시작 (OAuth 또는 개발용 간편 로그인)
- `POST /auth/logout` — 로그아웃 (세션 쿠키 만료)
- `GET /api/posts?page=1` — 게시글 목록
- `POST /api/posts` — 게시글 작성 (비로그인/로그인 지원)
- `GET /api/posts/:id` — 게시글 상세
- `PUT /api/posts/:id` — 게시글 수정
- `GET /api/posts/:id/comments` — 게시글별 댓글 목록
- `POST /api/comments` — 댓글 작성 (로그인 필수)
- `DELETE /api/comments/:id` — 댓글 삭제 (본인 댓글만 가능)