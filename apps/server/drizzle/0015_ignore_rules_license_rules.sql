CREATE TABLE `ignore_rules` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`asset_id` integer NOT NULL,
	`match` text NOT NULL,
	`reason` text NOT NULL,
	`until` integer,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `ignore_rules_asset_match` ON `ignore_rules` (`asset_id`,`match`);--> statement-breakpoint
ALTER TABLE `findings` ADD `ignored_until` integer;--> statement-breakpoint
ALTER TABLE `findings` ADD `ignore_rule_id` integer REFERENCES ignore_rules(id) ON DELETE set null;--> statement-breakpoint
ALTER TABLE `findings` ADD `auto_ignored` integer DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE `projects` ADD `license_use` text DEFAULT 'distribution' NOT NULL;--> statement-breakpoint
ALTER TABLE `projects` ADD `licenses_allowed` text DEFAULT '[]' NOT NULL;--> statement-breakpoint
ALTER TABLE `projects` ADD `licenses_denied` text DEFAULT '[]' NOT NULL;