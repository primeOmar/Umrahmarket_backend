-- One agent_documents row per agent.
-- POST /api/documents updates the agent's single row on every submission and
-- relies on this unique index so two simultaneous first submissions cannot
-- create two rows (the second insert gets 23505 and falls back to an update).

-- 1) Check for duplicates first. This must return no rows before step 2.
select user_id, count(*) as rows
from public.agent_documents
group by user_id
having count(*) > 1;

-- If it returns rows, keep the newest row per agent and delete the rest
-- (review them first — uncomment only once you are sure):
-- delete from public.agent_documents d
-- using public.agent_documents newer
-- where d.user_id = newer.user_id
--   and coalesce(d.updated_at, d.submitted_at) < coalesce(newer.updated_at, newer.submitted_at);

-- 2) Enforce it.
create unique index if not exists agent_documents_user_id_key
  on public.agent_documents (user_id);
