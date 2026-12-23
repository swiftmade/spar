CREATE TABLE `package_licenses` (
	`ecosystem` text NOT NULL,
	`name` text NOT NULL,
	`version` text NOT NULL,
	`licenses` text NOT NULL,
	`checked_at` integer NOT NULL,
	PRIMARY KEY(`ecosystem`, `name`, `version`)
);
--> statement-breakpoint
ALTER TABLE `packages` ADD `purl` text;--> statement-breakpoint
ALTER TABLE `packages` ADD `licenses` text;