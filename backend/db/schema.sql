PRAGMA foreign_keys = ON;

CREATE TABLE db_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);

-- source registry: SRC-xx (data sources, DATA_SOURCES.md) and REF-xx (official references)
CREATE TABLE sources (
  ref_id      TEXT PRIMARY KEY CHECK (ref_id GLOB 'SRC-[0-9][0-9]' OR ref_id GLOB 'REF-[0-9][0-9]'),
  kind        TEXT NOT NULL CHECK (kind IN ('data_source','reference')),
  name        TEXT NOT NULL,
  url         TEXT,
  reliability TEXT CHECK (reliability IN ('A','B','C')),
  usage_note  TEXT
);

-- controlled vocabularies (dictionary 4.1-4.6, 10.1) for UI drop-downs
CREATE TABLE vocabularies (vocab TEXT NOT NULL, value TEXT NOT NULL, meaning_ar TEXT NOT NULL, PRIMARY KEY (vocab, value));
CREATE TABLE scam_types (scam_type TEXT PRIMARY KEY, meaning_ar TEXT NOT NULL);

-- Scam DNA (dictionary 5 + 12): definition, indicators and the plain explanation
CREATE TABLE scam_dna (
  dna TEXT PRIMARY KEY, display_order INTEGER NOT NULL UNIQUE,
  name_ar TEXT NOT NULL, definition_ar TEXT NOT NULL, indicators_ar TEXT NOT NULL,
  simple_name_ar TEXT NOT NULL, scammer_does_ar TEXT NOT NULL, you_do_ar TEXT NOT NULL
);
-- domain classes (dictionary 9.4 v0.2.4) with their explanation
CREATE TABLE domain_classes (domain_class TEXT PRIMARY KEY, rank INTEGER NOT NULL UNIQUE,
  condition_ar TEXT NOT NULL, meaning_ar TEXT NOT NULL);

-- entities (9.1). has_verified_domain = 0 -> catalogue entry for claimed_entity only (no official domain known)
CREATE TABLE entities (
  entity_id TEXT PRIMARY KEY CHECK (entity_id GLOB 'ENT-[0-9][0-9][0-9]'),
  entity_name_ar TEXT NOT NULL UNIQUE,
  entity_name_en TEXT NOT NULL,
  entity_sector TEXT NOT NULL CHECK (entity_sector IN ('bank','government','delivery','telecom','ecommerce','other')),
  official_sender_ids TEXT,
  brand_tokens TEXT,
  has_verified_domain INTEGER NOT NULL CHECK (has_verified_domain IN (0,1)),
  notes TEXT
);

-- official domains (9.2): official_domain alone is the primary key (one domain -> one entity)
CREATE TABLE official_domains (
  official_domain TEXT PRIMARY KEY CHECK (official_domain = lower(official_domain)
      AND official_domain NOT LIKE 'http%' AND official_domain NOT LIKE 'www.%'
      AND instr(official_domain,'/') = 0 AND instr(official_domain,':') = 0 AND official_domain NOT LIKE '%.'),
  entity_id TEXT NOT NULL REFERENCES entities(entity_id),
  allow_subdomains TEXT NOT NULL CHECK (allow_subdomains IN ('yes','no')),
  domain_role TEXT NOT NULL CHECK (domain_role IN ('main_site','service_portal','payment','other')),
  verification_source TEXT NOT NULL CHECK (length(verification_source) > 0),
  verification_method TEXT NOT NULL CHECK (verification_method IN ('official_website','government_directory','official_app_store','other')),
  verified_on TEXT NOT NULL CHECK (verified_on GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
  verified_by TEXT NOT NULL CHECK (verified_by IN ('M1','M2','M3','M4')),
  evidence_level TEXT NOT NULL CHECK (evidence_level IN ('A','B')),
  ref_id TEXT NOT NULL REFERENCES sources(ref_id),
  notes TEXT
);
CREATE INDEX ix_official_domains_entity ON official_domains(entity_id);

-- brand tokens (9.8) normalised: one token -> one entity
CREATE TABLE brand_tokens (
  token TEXT PRIMARY KEY CHECK (token = lower(token) AND length(token) >= 4),
  entity_id TEXT NOT NULL REFERENCES entities(entity_id),
  basis TEXT NOT NULL
);
CREATE TABLE generic_token_blocklist (token TEXT PRIMARY KEY);
CREATE TABLE third_party_hosts (host TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('shortener','third_party_service')));

-- officially documented impersonating domains: stored DEFANGED only, kept apart from official domains
CREATE TABLE impersonation_domains (
  domain_defanged TEXT PRIMARY KEY CHECK (instr(domain_defanged,'[.]') > 0 AND instr(replace(domain_defanged,'[.]',''),'.') = 0),
  impersonated_entity_id TEXT NOT NULL REFERENCES entities(entity_id),
  ref_id TEXT NOT NULL REFERENCES sources(ref_id),
  evidence_level TEXT NOT NULL CHECK (evidence_level IN ('A','B')),
  pattern_ar TEXT, usage_ar TEXT, safety_note TEXT NOT NULL
);

-- domain verification round (DV): 'not_verified' is NOT a verdict of fraud (D17)
CREATE TABLE domain_verification_log (
  dv_id TEXT PRIMARY KEY, domain_checked TEXT NOT NULL,
  entity_id TEXT REFERENCES entities(entity_id),
  status TEXT NOT NULL CHECK (status IN ('verified','not_verified')),
  evidence_ar TEXT NOT NULL, source_url TEXT, checked_on TEXT NOT NULL, interpretation_ar TEXT NOT NULL
);

-- guidance (10, 10.1, 10.2)
CREATE TABLE guidance (
  guidance_id TEXT PRIMARY KEY CHECK (guidance_id GLOB 'GDN-[0-9][0-9][0-9]'),
  research_id TEXT NOT NULL,
  action_key TEXT NOT NULL,
  pillar TEXT NOT NULL CHECK (pillar IN ('protect','rescue')),
  scam_type TEXT NOT NULL CHECK (scam_type IN ('account_suspension','otp_theft','fake_fee_payment','fake_refund','fine_violation','prize_lottery','job_offer','investment','donation','family_emergency','other','all')),
  user_state TEXT NOT NULL CHECK (user_state IN ('not_interacted','clicked_link','entered_data','shared_otp','transferred_money','installed_app')),
  urgency TEXT NOT NULL CHECK (urgency IN ('immediate','soon','later')),
  priority INTEGER NOT NULL CHECK (priority >= 1),
  action_ar TEXT NOT NULL, action_simple_ar TEXT NOT NULL,
  contact_entity TEXT, contact_channel TEXT,
  source_name TEXT NOT NULL, source_url TEXT NOT NULL, ref_ids TEXT NOT NULL,
  evidence_level TEXT NOT NULL CHECK (evidence_level IN ('A','B')),
  verified_on TEXT NOT NULL,
  UNIQUE (action_key, scam_type, user_state),
  CHECK ((pillar = 'protect') = (user_state = 'not_interacted'))
);

-- messages (3.1 + 3.2 + 3.3): DEVELOPMENT rows only
CREATE TABLE messages (
  message_id TEXT PRIMARY KEY CHECK (message_id GLOB 'HSN-[0-9][0-9][0-9][0-9]'),
  unit_id TEXT NOT NULL UNIQUE,
  text TEXT NOT NULL CHECK (length(text) > 0),
  text_clean TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL CHECK (label IN ('scam','legit')),
  channel TEXT NOT NULL CHECK (channel IN ('sms','whatsapp','email','social_media','other','unknown')),
  sender_type TEXT NOT NULL CHECK (sender_type IN ('alphanumeric','local_mobile','international','short_code','email_address','unknown')),
  claimed_entity TEXT NOT NULL,
  claimed_entity_id TEXT REFERENCES entities(entity_id),
  entity_sector TEXT NOT NULL CHECK (entity_sector IN ('bank','government','delivery','telecom','ecommerce','other','none')),
  scam_type TEXT REFERENCES scam_types(scam_type),
  scam_dna TEXT,
  dialect TEXT NOT NULL CHECK (dialect IN ('msa','saudi','mixed','english','other')),
  language TEXT,
  source_type TEXT NOT NULL CHECK (source_type IN ('team_real','official_example','public_dataset','synthetic','circulated')),
  source_ref TEXT NOT NULL REFERENCES sources(ref_id),
  is_synthetic INTEGER NOT NULL CHECK (is_synthetic IN (0,1)),
  evidence_level TEXT CHECK (evidence_level IN ('confirmed','likely')),
  provenance TEXT CHECK (provenance IN ('direct_recipient','copied_by_owner','forwarded','post_screenshot','video_frame')),
  sender_verification TEXT CHECK (sender_verification IN ('official_domain_verified','sender_name_displayed_unverified','unverified')),
  consent TEXT CHECK (consent IN ('yes','unconfirmed')),
  consent_basis TEXT NOT NULL,
  consent_evidence TEXT NOT NULL,
  received_month TEXT NOT NULL,
  collected_by TEXT NOT NULL CHECK (collected_by IN ('M1','M2','M3','M4')),
  pii_removed TEXT NOT NULL CHECK (pii_removed = 'yes'),
  pii_flag INTEGER NOT NULL CHECK (pii_flag IN (0,1)),
  char_len INTEGER NOT NULL,
  urls TEXT, has_url INTEGER NOT NULL CHECK (has_url IN (0,1)),
  domains TEXT, domain_classes TEXT,
  domain_status TEXT NOT NULL CHECK (domain_status IN ('no_url','official','unknown','impersonation_suspect')),
  domain_is_official INTEGER CHECK (domain_is_official IN (0,1)),
  matched_entity_ids TEXT,
  dup_group TEXT NOT NULL,
  family_id TEXT NOT NULL,
  split TEXT NOT NULL CHECK (split = 'dev'),
  notes TEXT,
  -- Q5 / Q6 (DD-2)
  CHECK ((label = 'scam' AND scam_type IS NOT NULL AND length(scam_dna) > 0)
      OR (label = 'legit' AND scam_type IS NULL AND (scam_dna IS NULL OR scam_dna = ''))),
  -- Q13
  CHECK (claimed_entity = 'none' OR claimed_entity_id IS NOT NULL),
  -- real vs synthetic separation (SRC-04, D13)
  CHECK ((is_synthetic = 1 AND source_type = 'synthetic' AND source_ref = 'SRC-04' AND label = 'scam'
            AND evidence_level IS NULL AND provenance IS NULL)
      OR (is_synthetic = 0 AND source_type <> 'synthetic' AND evidence_level IS NOT NULL AND provenance IS NOT NULL)),
  -- D9: real rows in the supervised dev set need confirmed consent
  CHECK (is_synthetic = 1 OR consent = 'yes'),
  -- QM2 / QM3
  CHECK ((domain_status = 'no_url') = (has_url = 0)),
  CHECK ((domain_status = 'no_url' AND domain_is_official IS NULL)
      OR (domain_status = 'official' AND domain_is_official = 1)
      OR (domain_status IN ('unknown','impersonation_suspect') AND domain_is_official = 0))
);
CREATE INDEX ix_messages_label ON messages(label, is_synthetic);
CREATE INDEX ix_messages_scam_type ON messages(scam_type);

CREATE TABLE message_dna (
  message_id TEXT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
  dna TEXT NOT NULL REFERENCES scam_dna(dna),
  PRIMARY KEY (message_id, dna)
);
CREATE TABLE message_domains (
  message_id TEXT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
  position INTEGER NOT NULL CHECK (position >= 1),
  host_defanged TEXT NOT NULL CHECK (instr(replace(host_defanged,'[.]',''),'.') = 0),
  domain_class TEXT NOT NULL REFERENCES domain_classes(domain_class),
  matched_entity_id TEXT REFERENCES entities(entity_id),
  PRIMARY KEY (message_id, position),
  CHECK ((domain_class = 'official') = (matched_entity_id IS NOT NULL))
);

-- conversations (11.1, 11.2): created empty (G11: no conversation data yet)
CREATE TABLE conversations (
  conversation_id TEXT PRIMARY KEY CHECK (conversation_id GLOB 'CNV-[0-9][0-9][0-9]'),
  label TEXT NOT NULL CHECK (label IN ('scam','legit')),
  scam_type TEXT REFERENCES scam_types(scam_type),
  channel TEXT NOT NULL CHECK (channel IN ('sms','whatsapp','email','social_media','other','unknown')),
  claimed_entity TEXT NOT NULL,
  turning_point_turn INTEGER,
  source_type TEXT NOT NULL CHECK (source_type IN ('team_real','official_example','public_dataset','synthetic','circulated')),
  source_ref TEXT NOT NULL REFERENCES sources(ref_id),
  pii_removed TEXT NOT NULL CHECK (pii_removed = 'yes'),
  consent TEXT CHECK (consent IN ('yes')),
  notes TEXT,
  CHECK ((label = 'scam') = (turning_point_turn IS NOT NULL))
);
CREATE TABLE conversation_turns (
  conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
  turn_no INTEGER NOT NULL CHECK (turn_no >= 1),
  speaker TEXT NOT NULL CHECK (speaker IN ('counterpart','user')),
  text TEXT NOT NULL,
  turn_dna TEXT,
  PRIMARY KEY (conversation_id, turn_no)
);

-- ---------------------------------------------------------------- views for the team
CREATE VIEW v_dev_messages AS
  SELECT m.message_id, m.text, m.label, m.scam_type, m.scam_dna, m.claimed_entity, m.entity_sector, m.channel,
         m.dialect, m.domain_status, m.is_synthetic,
         CASE m.is_synthetic WHEN 1 THEN 'synthetic' ELSE 'real' END AS origin, m.evidence_level, m.source_ref
  FROM messages m;
CREATE VIEW v_entity_domains AS
  SELECT e.entity_id, e.entity_name_ar, e.entity_name_en, e.entity_sector, d.official_domain, d.allow_subdomains,
         d.domain_role, d.evidence_level, d.verification_source
  FROM entities e JOIN official_domains d ON d.entity_id = e.entity_id;
CREATE VIEW v_message_dna_explained AS
  SELECT md.message_id, s.dna, s.display_order, s.name_ar, s.simple_name_ar, s.scammer_does_ar, s.you_do_ar
  FROM message_dna md JOIN scam_dna s ON s.dna = md.dna;
CREATE VIEW v_guidance_ordered AS
  SELECT g.*, CASE g.urgency WHEN 'immediate' THEN 1 WHEN 'soon' THEN 2 ELSE 3 END AS urgency_rank
  FROM guidance g;
