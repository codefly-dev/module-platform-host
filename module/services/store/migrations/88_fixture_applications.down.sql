SET LOCAL lock_timeout = '15s';
-- Dropping the record returns a fixture host to applying its whole fixture at
-- every start, as an image from below this migration does: nothing a start
-- already applied is lost, and the next start applies it over what stands.
DROP TABLE public.fixture_applications;
