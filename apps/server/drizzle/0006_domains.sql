CREATE TABLE `domains` (
	`asset_id` integer PRIMARY KEY NOT NULL,
	`hostname` text NOT NULL,
	`verification_token` text NOT NULL,
	`verified_at` integer,
	`last_checked_at` integer,
	`last_error` text,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `domains_hostname_unique` ON `domains` (`hostname`);--> statement-breakpoint
PRAGMA foreign_keys=OFF;--> statement-breakpoint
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
	`first_seen_run_id` integer,
	`last_seen_run_id` integer,
	`first_seen_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	`fixed_at` integer,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`attributed_asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
INSERT INTO `__new_findings`("id", "asset_id", "attributed_asset_id", "attribution", "fingerprint", "issue_key", "kind", "tool", "rule_id", "title", "severity", "file", "line", "vulnerability_id", "details", "status", "ignored_reason", "first_seen_run_id", "last_seen_run_id", "first_seen_at", "last_seen_at", "fixed_at") SELECT "id", "asset_id", "attributed_asset_id", "attribution", "fingerprint", "issue_key", "kind", "tool", "rule_id", "title", "severity", "file", "line", "vulnerability_id", "details", "status", "ignored_reason", "first_seen_run_id", "last_seen_run_id", "first_seen_at", "last_seen_at", "fixed_at" FROM `findings`;--> statement-breakpoint
DROP TABLE `findings`;--> statement-breakpoint
ALTER TABLE `__new_findings` RENAME TO `findings`;--> statement-breakpoint
PRAGMA foreign_keys=ON;--> statement-breakpoint
CREATE UNIQUE INDEX `findings_asset_fingerprint` ON `findings` (`asset_id`,`fingerprint`);--> statement-breakpoint
CREATE INDEX `findings_status_asset` ON `findings` (`status`,`asset_id`);--> statement-breakpoint
CREATE INDEX `findings_attributed_asset` ON `findings` (`attributed_asset_id`);