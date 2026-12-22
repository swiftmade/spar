CREATE TABLE `advisories` (
	`id` text PRIMARY KEY NOT NULL,
	`modified` text NOT NULL,
	`data` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `alerts` (
	`asset_id` integer NOT NULL,
	`fingerprint` text NOT NULL,
	`reason` text NOT NULL,
	`created_at` integer NOT NULL,
	`sent_at` integer,
	`baseline` integer DEFAULT false NOT NULL,
	PRIMARY KEY(`asset_id`, `fingerprint`, `reason`),
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `asset_sources` (
	`asset_id` integer NOT NULL,
	`source` text NOT NULL,
	`first_completed_at` integer NOT NULL,
	PRIMARY KEY(`asset_id`, `source`),
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `packages` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`asset_id` integer NOT NULL,
	`type` text NOT NULL,
	`target` text NOT NULL,
	`name` text NOT NULL,
	`version` text NOT NULL,
	`direct` integer NOT NULL,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `packages_asset` ON `packages` (`asset_id`);--> statement-breakpoint
-- Findings that exist when alerts arrive are not news: record them as baseline, so upgrading spar sends nothing.
INSERT INTO `alerts` (`asset_id`, `fingerprint`, `reason`, `created_at`, `baseline`)
SELECT `asset_id`, `fingerprint`, 'critical', unixepoch(), 1 FROM `findings` WHERE `status` IN ('open', 'ignored') AND `severity` = 'critical';
--> statement-breakpoint
INSERT INTO `alerts` (`asset_id`, `fingerprint`, `reason`, `created_at`, `baseline`)
SELECT f.`asset_id`, f.`fingerprint`, 'exploited', unixepoch(), 1
FROM `findings` f JOIN `vulnerability_intel` v ON v.`id` = f.`vulnerability_id`
WHERE f.`status` IN ('open', 'ignored') AND v.`known_exploited` = 1;
