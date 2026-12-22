CREATE TABLE `findings` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`repository_id` integer NOT NULL,
	`fingerprint` text NOT NULL,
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
	FOREIGN KEY (`repository_id`) REFERENCES `repositories`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `findings_repository_fingerprint` ON `findings` (`repository_id`,`fingerprint`);--> statement-breakpoint
CREATE TABLE `scan_runs` (
	`id` integer PRIMARY KEY NOT NULL,
	`repository_id` integer NOT NULL,
	`event` text NOT NULL,
	`branch` text,
	`head_sha` text NOT NULL,
	`html_url` text NOT NULL,
	`status` text NOT NULL,
	`note` text,
	`finding_count` integer,
	`completed_at` integer NOT NULL,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL,
	FOREIGN KEY (`repository_id`) REFERENCES `repositories`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `vulnerability_intel` (
	`id` text PRIMARY KEY NOT NULL,
	`epss` real,
	`epss_percentile` real,
	`known_exploited` integer DEFAULT false NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
ALTER TABLE `repositories` ADD `setup_pr_workflow_hash` text;--> statement-breakpoint
ALTER TABLE `repositories` ADD `workflow_hash` text;