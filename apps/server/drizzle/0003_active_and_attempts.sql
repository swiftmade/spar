ALTER TABLE `repositories` ADD `active` integer DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE `scan_runs` ADD `attempt` integer DEFAULT 1 NOT NULL;--> statement-breakpoint
UPDATE `repositories` SET `active` = 1 WHERE `setup_status` = 'installed' OR `workflow_hash` IS NOT NULL;
