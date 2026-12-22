CREATE TABLE `hosts` (
	`asset_id` integer PRIMARY KEY NOT NULL,
	`key_hash` text NOT NULL,
	`last_report_at` integer,
	`agent_version` text,
	`facts` text,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `hosts_key_hash_unique` ON `hosts` (`key_hash`);