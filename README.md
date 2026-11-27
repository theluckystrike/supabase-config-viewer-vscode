# Supabase Config & RLS Auditor for VS Code

Inspect `supabase/config.toml`, `*.supabase.toml` and `supabase.toml` files in VS Code without running the Supabase CLI, Docker, or calling any cloud service. Supabase configs often ship with `enable_anonymous_sign_ins = true`, disabled email confirmations, exposed `public` storage buckets, Edge Functions with `verify_jwt = false`, plaintext OAuth or JWT secrets, or weak password rules. This extension parses Supabase TOML files statically in plain JavaScript with zero network calls.

![Supabase Config & RLS Auditor showing API, DB, Auth, Storage, Realtime and Edge Functions configuration, port and schema exposure, and static security findings](images/screenshot.png)

## What it opens

- `supabase/config.toml`, `*.supabase.toml` and `supabase.toml` files (parsed statically without executing CLI commands).
- Any matching file via the Command Palette or Explorer context menu (Open in Supabase Config & RLS Auditor).
- Nothing to install, no Supabase CLI or Docker invoked, no cloud or network calls.

## The free part

- Project summary bar: shows `project_id`, Postgres major version, line count, and counts for services, ports, exposed schemas, storage buckets, Edge Functions, OAuth providers and security findings.
- Structured explorer: searchable, filterable table covering API, DB, Auth, Storage, Realtime, Studio, Inbucket, Analytics and Edge Functions settings.
- Dedicated tabs for Services & Ports (port map and exposed schemas), Auth & Functions (auth policy, OAuth providers, storage buckets and Edge Function JWT verification), and Static Findings.
- Static security findings: flags `enable_anonymous_sign_ins = true`, `enable_confirmations = false`, public storage buckets, `verify_jwt = false` on Edge Functions, plaintext `jwt_secret` or OAuth secrets not wrapped in `env(...)`, weak `minimum_password_length` values, and overly broad exposed schemas.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown Supabase auth, Edge Function and storage security audit for one file or a folder, compare two `config.toml` files in Markdown, or export Markdown and CSV service, port, bucket and Edge Function inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a 300-line `supabase/config.toml` in plain text makes it easy to miss one Edge Function with `verify_jwt = false`, a `public = true` storage bucket, or a plaintext secret left outside `env(...)`. A local inspector puts ports, exposed schemas, auth flags, buckets, functions and security findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-supabase-config-viewer/](https://vscode.zovo.one/extensions/zovo-supabase-config-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
