CREATE TABLE `asset_links` (
	`from_asset_id` integer NOT NULL,
	`to_asset_id` integer NOT NULL,
	`relation` text NOT NULL,
	`confirmed` integer DEFAULT false NOT NULL,
	`evidence` text,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL,
	PRIMARY KEY(`from_asset_id`, `to_asset_id`, `relation`),
	FOREIGN KEY (`from_asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`to_asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `asset_links_to` ON `asset_links` (`to_asset_id`);--> statement-breakpoint
CREATE TABLE `asset_projects` (
	`asset_id` integer NOT NULL,
	`project_id` integer NOT NULL,
	PRIMARY KEY(`asset_id`, `project_id`),
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`project_id`) REFERENCES `projects`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `asset_projects_project` ON `asset_projects` (`project_id`);--> statement-breakpoint
CREATE TABLE `assets` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`type` text NOT NULL,
	`name` text NOT NULL,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL
);
--> statement-breakpoint
CREATE TABLE `projects` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`name` text NOT NULL,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `projects_name_unique` ON `projects` (`name`);--> statement-breakpoint
-- Every repository becomes an asset. Columns are added in place rather than by rebuilding the table:
-- this runs inside a transaction, where foreign keys cannot be switched off, and rebuilding `repositories`
-- would cascade-delete the pull request reviews that reference it. (So the column is NOT NULL in code only.)
ALTER TABLE `repositories` ADD `asset_id` integer REFERENCES assets(id) ON DELETE cascade;--> statement-breakpoint
CREATE TEMP TABLE `_repository_assets` AS SELECT `id` AS `repository_id`, row_number() OVER (ORDER BY `id`) AS `asset_id` FROM `repositories`;--> statement-breakpoint
INSERT INTO `assets` (`id`, `type`, `name`) SELECT m.`asset_id`, 'repository', r.`full_name` FROM `_repository_assets` m JOIN `repositories` r ON r.`id` = m.`repository_id`;--> statement-breakpoint
UPDATE `repositories` SET `asset_id` = (SELECT `asset_id` FROM `_repository_assets` WHERE `repository_id` = `repositories`.`id`);--> statement-breakpoint
CREATE UNIQUE INDEX `repositories_asset_id_unique` ON `repositories` (`asset_id`);--> statement-breakpoint
-- A repository removed from GitHub (or its whole installation) takes its asset, and so its findings, with it.
CREATE TRIGGER `repositories_delete_asset` AFTER DELETE ON `repositories` BEGIN DELETE FROM `assets` WHERE `id` = OLD.`asset_id`; END;--> statement-breakpoint
CREATE TABLE `__new_findings` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`asset_id` integer NOT NULL,
	`attributed_asset_id` integer,
	`attribution` text,
	`fingerprint` text NOT NULL,
	`issue_key` text NOT NULL,
	`kind` text NOT NULL,
	`tool` text NOT NULL,
	`rule_id` text NOT NULL,
	`title` text NOT NULL,
	`severity` text NOT NULL,
	`file` text,
	`line` integer,
	`vulnerability_id` text,
	`details` text NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`ignored_reason` text,
	`first_seen_run_id` integer NOT NULL,
	`last_seen_run_id` integer NOT NULL,
	`first_seen_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	`fixed_at` integer,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`attributed_asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
INSERT INTO `__new_findings`("id", "asset_id", "fingerprint", "issue_key", "kind", "tool", "rule_id", "title", "severity", "file", "line", "vulnerability_id", "details", "status", "ignored_reason", "first_seen_run_id", "last_seen_run_id", "first_seen_at", "last_seen_at", "fixed_at")
  SELECT f."id", m."asset_id", f."fingerprint", f."issue_key", f."kind", f."tool", f."rule_id", f."title", f."severity", f."file", f."line", f."vulnerability_id", f."details", f."status", f."ignored_reason", f."first_seen_run_id", f."last_seen_run_id", f."first_seen_at", f."last_seen_at", f."fixed_at"
  FROM `findings` f JOIN `_repository_assets` m ON m."repository_id" = f."repository_id";--> statement-breakpoint
DROP TABLE `findings`;--> statement-breakpoint
ALTER TABLE `__new_findings` RENAME TO `findings`;--> statement-breakpoint
CREATE UNIQUE INDEX `findings_asset_fingerprint` ON `findings` (`asset_id`,`fingerprint`);--> statement-breakpoint
CREATE INDEX `findings_status_asset` ON `findings` (`status`,`asset_id`);--> statement-breakpoint
CREATE INDEX `findings_attributed_asset` ON `findings` (`attributed_asset_id`);--> statement-breakpoint
CREATE TABLE `__new_scan_runs` (
	`id` integer PRIMARY KEY NOT NULL,
	`asset_id` integer NOT NULL,
	`event` text NOT NULL,
	`branch` text,
	`head_sha` text NOT NULL,
	`html_url` text NOT NULL,
	`status` text NOT NULL,
	`attempt` integer DEFAULT 1 NOT NULL,
	`note` text,
	`finding_count` integer,
	`completed_at` integer NOT NULL,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
INSERT INTO `__new_scan_runs`("id", "asset_id", "event", "branch", "head_sha", "html_url", "status", "attempt", "note", "finding_count", "completed_at", "created_at")
  SELECT r."id", m."asset_id", r."event", r."branch", r."head_sha", r."html_url", r."status", r."attempt", r."note", r."finding_count", r."completed_at", r."created_at"
  FROM `scan_runs` r JOIN `_repository_assets` m ON m."repository_id" = r."repository_id";--> statement-breakpoint
DROP TABLE `scan_runs`;--> statement-breakpoint
ALTER TABLE `__new_scan_runs` RENAME TO `scan_runs`;--> statement-breakpoint
CREATE INDEX `scan_runs_asset` ON `scan_runs` (`asset_id`);--> statement-breakpoint
DROP TABLE `_repository_assets`;
