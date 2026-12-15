-- Chat FAQs: answers the public chat widget shows visitors without a person.
-- Managed from Superadmin → FAQs. Safe to run more than once.

create table if not exists public.chat_faqs (
  id               uuid primary key default gen_random_uuid(),
  question         text not null check (char_length(question) between 5 and 300),
  answer           text not null check (char_length(answer) between 5 and 3000),
  strong_keywords  text[] not null default '{}',   -- 2 points each; one is enough
  keywords         text[] not null default '{}',   -- 1 point each
  phrases          text[] not null default '{}',   -- 3 points each
  active           boolean not null default true,
  sort_order       integer not null default 0,
  created_by       text,
  updated_by       text,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

create index if not exists chat_faqs_active_idx on public.chat_faqs (active, sort_order);

-- Only the backend (service role) reads/writes this table.
alter table public.chat_faqs enable row level security;

-- Starter FAQs (only when the table is empty), taken from the site's FAQ section.
insert into public.chat_faqs (question, answer, strong_keywords, keywords, phrases, sort_order)
select * from (values
  ('How much does an Umrah package cost from Kenya?',
   'Umrah package prices from Kenya depend on hotel star rating, distance from the Haram, flight class and season. On UmrahMarket every price is set by the verified agent posting it, so you can compare current prices, hotels and inclusions side by side before booking.',
   array['cost','price','prices','cheap','budget'], array['umrah','package','kenya','how much'], array['how much','umrah cost','package price'], 10),
  ('How do I know if an Umrah or Hajj agent is licensed?',
   'A legitimate agency in Kenya should hold a Tourism Regulatory Authority (TRA) licence, a KRA tax compliance certificate and, for ticketing, IATA accreditation. UmrahMarket checks these documents before an agent is marked Verified.',
   array['licensed','licence','license','verified','legit','genuine','tra'], array['agent','agency','trust','safe'], array['is the agent verified','licensed agent'], 20),
  ('What is included in an Umrah package from Nairobi?',
   'Most packages include return flights, Saudi visa processing, hotels in Makkah and Madinah and transport between the cities. Higher tiers add hotels closer to the Haram, guided ziyarat and meals. Inclusions vary by package, so check the package page.',
   array['included','includes','inclusions','visa','hotel','flights'], array['package','nairobi','what'], array['what is included','does it include'], 30),
  ('When should I book Hajj or Umrah?',
   'Book Hajj several months before Dhul Hijjah because visas and seats are limited. Umrah can be done any time of year; Ramadan and school holidays are busiest, so booking early gets better prices.',
   array['when','book early','season','ramadan','dates'], array['book','booking','hajj','umrah'], array['when should i book','best time'], 40),
  ('Can I pay for Umrah in installments?',
   'Yes. With Lipa Mdogo Mdogo you save little by little on UmrahMarket until your balance covers a package, then book with a verified agent. You can also pay for a chosen package in parts before the deadline (pay in bits).',
   array['installments','instalments','installment','lipa','mdogo','save','savings','deposit'], array['pay','payment','plan'], array['lipa mdogo mdogo','pay in bits','pay in installments','pay little by little'], 50),
  ('How can I pay?',
   'You can pay by M-Pesa or by bank card (Visa / Mastercard) at checkout. The amount to pay is always shown before you confirm.',
   array['mpesa','m-pesa','card','visa','mastercard','paystack'], array['pay','payment','method'], array['how do i pay','payment methods','pay with mpesa'], 60),
  ('Is UmrahMarket safe to book with?',
   'UmrahMarket only lists agencies that have passed verification (licensing, tax compliance and accreditation). Payments are confirmed against the agency''s service before the agency is fully paid.',
   array['safe','scam','trust','secure','refund'], array['booking','umrahmarket'], array['is it safe','can i trust'], 70),
  ('What is the difference between Hajj and Umrah?',
   'Hajj is the obligatory pilgrimage performed once a year on fixed dates in Dhul Hijjah, for those who are able. Umrah is a shorter pilgrimage that can be performed any time of the year with fewer rituals.',
   array['difference','hajj vs umrah'], array['hajj','umrah'], array['difference between hajj and umrah'], 80),
  ('Is travel to Saudi Arabia open from Kenya right now?',
   'Travel from Kenya to Saudi Arabia is currently suspended. Our agents are preparing new packages and more will be available as soon as travel resumes, InshaAllah. You can still start saving with Lipa Mdogo Mdogo.',
   array['suspended','restrictions','closed','ban','open','travel ban'], array['travel','saudi','kenya','now'], array['is travel open','travel restrictions','can i travel'], 5)
) as v(question, answer, strong_keywords, keywords, phrases, sort_order)
where not exists (select 1 from public.chat_faqs);

-- Make Supabase's API see the new table straight away.
NOTIFY pgrst, 'reload schema';
