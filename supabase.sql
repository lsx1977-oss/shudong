-- ============================================================
-- 癖好树洞 · 数据库初始化（可重复执行）
-- 在 Supabase SQL Editor 里整段执行。之前跑过旧版也可以直接跑这份。
--
-- 设计：
--   - 前端只能读安全的列（del_key、uid 读不到）
--   - 所有写操作走 RPC：发帖 / 评论返回一次 del_key，只存在发帖人本机
--   - 撤回帖子要 del_key，并且只能在 10 分钟内
-- ============================================================

create extension if not exists pgcrypto;

-- ---------- 表 ----------
create table if not exists public.secrets (
  id          uuid primary key default gen_random_uuid(),
  body        text not null check (char_length(body) between 1 and 200),
  tag         text,
  name        text not null default '匿名',
  uid         text,
  del_key     text not null default encode(gen_random_bytes(12), 'hex'),
  likes       int  not null default 0,
  created_at  timestamptz not null default now()
);

create table if not exists public.comments (
  id          uuid primary key default gen_random_uuid(),
  secret_id   uuid not null references public.secrets(id) on delete cascade,
  body        text not null check (char_length(body) between 1 and 120),
  name        text not null default '匿名',
  uid         text,
  del_key     text not null default encode(gen_random_bytes(12), 'hex'),
  likes       int  not null default 0,
  created_at  timestamptz not null default now()
);

-- 字段兜底
alter table public.secrets  drop constraint if exists secrets_name_len;
alter table public.secrets  add  constraint secrets_name_len  check (char_length(name) <= 20);
alter table public.comments drop constraint if exists comments_name_len;
alter table public.comments add  constraint comments_name_len check (char_length(name) <= 20);
alter table public.secrets  drop constraint if exists secrets_tag_ok;
alter table public.secrets  add  constraint secrets_tag_ok
  check (tag is null or tag in ('身体','穿着','场景','玩法','角色','收藏','换妻','NTR','TS'));

-- ---------- 索引 ----------
create index if not exists secrets_created_idx  on public.secrets  (created_at desc);
create index if not exists secrets_tag_idx      on public.secrets  (tag);
create index if not exists comments_secret_idx  on public.comments (secret_id, created_at);
create index if not exists comments_hot_idx     on public.comments (secret_id, likes desc);

-- ---------- 行级安全：只读 ----------
alter table public.secrets  enable row level security;
alter table public.comments enable row level security;

drop policy if exists secrets_read     on public.secrets;
drop policy if exists comments_read    on public.comments;
drop policy if exists secrets_insert   on public.secrets;
drop policy if exists comments_insert  on public.comments;
drop policy if exists secrets_delete   on public.secrets;
drop policy if exists comments_delete  on public.comments;

create policy secrets_read  on public.secrets  for select using (true);
create policy comments_read on public.comments for select using (true);

-- ---------- 权限：只给安全列的读权限，不给任何写权限 ----------
grant usage on schema public to anon, authenticated;
revoke all on table public.secrets, public.comments from anon, authenticated;
grant select (id, body, tag, name, likes, created_at)       on public.secrets  to anon, authenticated;
grant select (id, secret_id, body, name, likes, created_at) on public.comments to anon, authenticated;

-- ---------- 列表视图（带评论数） ----------
drop view if exists public.secrets_feed;
create view public.secrets_feed with (security_invoker = true) as
select
  s.id, s.body, s.tag, s.name, s.likes, s.created_at,
  count(c.id)::int as cm_count
from public.secrets s
left join public.comments c on c.secret_id = s.id
group by s.id;

revoke all on public.secrets_feed from anon, authenticated;
grant select on public.secrets_feed to anon, authenticated;

-- ---------- 写操作 RPC ----------
create or replace function public.post_secret(p_body text, p_tag text, p_name text)
returns table (id uuid, del_key text, created_at timestamptz)
language sql security definer set search_path = public as $$
  insert into secrets (body, tag, name)
  values (p_body, nullif(p_tag, ''), coalesce(nullif(p_name, ''), '匿名'))
  returning secrets.id, secrets.del_key, secrets.created_at;
$$;

create or replace function public.delete_secret(p_id uuid, p_key text)
returns boolean language sql security definer set search_path = public as $$
  with d as (
    delete from secrets
    where id = p_id and del_key = p_key
      and created_at > now() - interval '10 minutes'
    returning 1
  )
  select exists (select 1 from d);
$$;

create or replace function public.post_comment(p_secret uuid, p_body text, p_name text)
returns table (id uuid, del_key text, created_at timestamptz)
language sql security definer set search_path = public as $$
  insert into comments (secret_id, body, name)
  values (p_secret, p_body, coalesce(nullif(p_name, ''), '匿名'))
  returning comments.id, comments.del_key, comments.created_at;
$$;

create or replace function public.delete_comment(p_id uuid, p_key text)
returns boolean language sql security definer set search_path = public as $$
  with d as (delete from comments where id = p_id and del_key = p_key returning 1)
  select exists (select 1 from d);
$$;

create or replace function public.like_secret(p_id uuid)
returns void language sql security definer set search_path = public as $$
  update secrets set likes = likes + 1 where id = p_id;
$$;

create or replace function public.top_comment(p_id uuid)
returns void language sql security definer set search_path = public as $$
  update comments set likes = likes + 1 where id = p_id;
$$;

grant execute on function public.post_secret(text, text, text)  to anon, authenticated;
grant execute on function public.delete_secret(uuid, text)      to anon, authenticated;
grant execute on function public.post_comment(uuid, text, text) to anon, authenticated;
grant execute on function public.delete_comment(uuid, text)     to anon, authenticated;
grant execute on function public.like_secret(uuid)              to anon, authenticated;
grant execute on function public.top_comment(uuid)              to anon, authenticated;

-- ---------- 可选：90 天自动清（不对外开放） ----------
create or replace function public.purge_old()
returns void language sql security definer set search_path = public as $$
  delete from secrets where created_at < now() - interval '90 days';
$$;
revoke execute on function public.purge_old() from public, anon, authenticated;
-- 配 pg_cron 后每天跑一次：
-- select cron.schedule('purge-secrets', '0 4 * * *', 'select public.purge_old()');

-- 让 PostgREST 立刻认出新函数
notify pgrst, 'reload schema';
