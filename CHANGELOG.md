# Changelog

## 0.1.0

- First release: `supabase/config.toml`, `*.supabase.toml` and `supabase.toml` files in a read-only offline inspector, parsed statically in plain JavaScript with zero Supabase CLI or cloud calls.
- API, DB, Auth, Storage, Realtime and Edge Functions explorer with port and schema exposure tables and static security findings (`enable_anonymous_sign_ins = true`, `enable_confirmations = false`, public storage buckets, `verify_jwt = false` on Edge Functions, plaintext secrets outside `env(...)`, weak `minimum_password_length`).
- Zovo Pro tools with 1 free try each: Markdown Supabase auth, Edge Function and storage security audit, two-file config diff, and Markdown plus CSV service, port, bucket and function inventory export. Get Zovo Pro first shows what Pro includes and the tries left, in an editor tab.
