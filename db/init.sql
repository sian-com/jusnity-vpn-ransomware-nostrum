-- 教材用の架空データのみ。実在の組織・人物・製品とは関係ありません。

-- 層3：アプリ接続ロールは非スーパーユーザー。権限は末尾で業務に要る最小限だけを与える
CREATE ROLE lab_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'lab_app_demo_pass';

-- リモートアクセス（VPN 相当）の利用者
CREATE TABLE lab_users (
    user_id          SERIAL PRIMARY KEY,
    username         VARCHAR(64) NOT NULL UNIQUE,
    display_name     VARCHAR(64) NOT NULL,
    role             VARCHAR(20) NOT NULL CHECK (role IN ('remote_staff', 'it_admin')),
    home_share       VARCHAR(32) NOT NULL,
    password_sha256  CHAR(64)    NOT NULL,
    mfa_code         VARCHAR(6)  NOT NULL,  -- 教材用の固定ワンタイムコード（実運用では TOTP や FIDO2 を使う）
    account_status   VARCHAR(16) NOT NULL CHECK (account_status IN ('active', 'retired')),
    failed_attempts  INTEGER     NOT NULL DEFAULT 0,
    is_locked        BOOLEAN     NOT NULL DEFAULT FALSE
);

-- パスワードは教材用の固定ソルト付き SHA-256（実運用では Argon2id などを使う）
INSERT INTO lab_users (username, display_name, role, home_share, password_sha256, mfa_code, account_status) VALUES
    ('lab_staff_yamada', '山田 太郎', 'remote_staff', 'dev',
        encode(sha256(convert_to('lab-salt:Lab-Staff-Pass-01', 'UTF8')), 'hex'), '112233', 'active'),
    ('lab_staff_sato', '佐藤 花子', 'remote_staff', 'support',
        encode(sha256(convert_to('lab-salt:Lab-Staff-Pass-02', 'UTF8')), 'hex'), '445566', 'active'),
    ('lab_admin_suzuki', '鈴木 一郎', 'it_admin', 'ops',
        encode(sha256(convert_to('lab-salt:Lab-Admin-Pass-03', 'UTF8')), 'hex'), '778899', 'active'),
    -- 契約が終わった保守委託先の共用アカウント。無効化されずに残っている
    ('lab_vendor_old', '旧保守委託先（共用）', 'it_admin', 'ops',
        encode(sha256(convert_to('lab-salt:Welcome2024', 'UTF8')), 'hex'), '000000', 'retired');

CREATE TABLE vpn_sessions (
    session_id    SERIAL PRIMARY KEY,
    token_sha256  CHAR(64)    NOT NULL UNIQUE,
    user_id       INTEGER     NOT NULL REFERENCES lab_users(user_id),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 社内ファイルサーバー相当（共有フォルダ単位）
CREATE TABLE lab_files (
    file_id     INTEGER      PRIMARY KEY,
    share       VARCHAR(32)  NOT NULL,
    path        VARCHAR(200) NOT NULL,
    content     TEXT         NOT NULL,
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT now()
);

INSERT INTO lab_files (file_id, share, path, content) VALUES
    (101, 'dev', '/dev/release-notes.md', E'# デモ学習ポータル リリースノート（架空）\nv0.9: 進捗グラフを追加'),
    (102, 'dev', '/dev/build-config.txt', E'build_target=demo_learning_portal\nstage=lab'),
    (201, 'support', '/support/inquiries.csv', E'name,address,phone,email\n山田 太郎,東京都サンプル区1-1,090-0000-0011,taro.yamada@example.invalid'),
    (202, 'support', '/support/faq.md', E'# よくある質問（架空）\nQ. パスワードを忘れた場合は？'),
    (301, 'accounting', '/accounting/invoices.csv', E'name,address,phone,email,amount\n佐藤 花子,東京都サンプル区2-2,090-0000-0022,hanako.sato@example.invalid,12000'),
    (401, 'ops', '/ops/runbook.md', E'# 運用手順書（架空）\n障害時はバックアップから復元する');

-- バックアップ（教材では同じ DB の別表に置く。実運用では別媒体・オフライン・不変ストレージを使う）
CREATE TABLE lab_backups (
    backup_id       INTEGER      PRIMARY KEY,
    file_id         INTEGER      NOT NULL,
    content         TEXT         NOT NULL,
    content_sha256  CHAR(64)     NOT NULL,
    taken_at        TIMESTAMPTZ  NOT NULL DEFAULT now()
);

INSERT INTO lab_backups (backup_id, file_id, content, content_sha256)
SELECT 9000 + file_id, file_id, content, encode(sha256(convert_to(content, 'UTF8')), 'hex')
FROM lab_files;

-- 層4：接続・操作の記録（アプリは追記だけができる）
CREATE TABLE remote_access_events (
    event_id     BIGSERIAL    PRIMARY KEY,
    occurred_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    username     VARCHAR(64),
    event_type   VARCHAR(40)  NOT NULL,
    decision     VARCHAR(40)  NOT NULL,
    target_ref   VARCHAR(160) NOT NULL
);

-- 層3：最小権限。表の持ち主は postgres のまま（lab_app は DROP・ALTER・TRUNCATE できない）
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE CREATE ON DATABASE lab_office FROM PUBLIC;
REVOKE TEMPORARY ON DATABASE lab_office FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_office TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;

-- 利用者：照合のための参照と、失敗回数・ロックの更新だけ
GRANT SELECT ON lab_users TO lab_app;
GRANT UPDATE (failed_attempts, is_locked) ON lab_users TO lab_app;

-- セッション：発行と照合だけ
GRANT SELECT, INSERT ON vpn_sessions TO lab_app;
GRANT USAGE ON SEQUENCE vpn_sessions_session_id_seq TO lab_app;

-- ファイル：参照と内容の更新だけ（DELETE・TRUNCATE は不可）
GRANT SELECT ON lab_files TO lab_app;
GRANT UPDATE (content, updated_at) ON lab_files TO lab_app;

-- バックアップ：参照だけ（INSERT・UPDATE・DELETE・TRUNCATE は不可。取得と復元は別の管理経路で行う）
GRANT SELECT ON lab_backups TO lab_app;

-- 記録：追記だけ（SELECT・UPDATE・DELETE・TRUNCATE は不可）
GRANT INSERT ON remote_access_events TO lab_app;
GRANT USAGE ON SEQUENCE remote_access_events_event_id_seq TO lab_app;
