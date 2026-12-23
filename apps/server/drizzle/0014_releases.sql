CREATE TABLE `releases` (
	`id` integer PRIMARY KEY NOT NULL,
	`asset_id` integer NOT NULL,
	`tag` text NOT NULL,
	`published_at` integer NOT NULL,
	`status` text NOT NULL,
	`note` text,
	`commit` text,
	`requested_at` integer,
	`sbom` text,
	FOREIGN KEY (`asset_id`) REFERENCES `assets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `releases_asset` ON `releases` (`asset_id`);--> statement-breakpoint
ALTER TABLE `repositories` ADD `releases_since` integer;