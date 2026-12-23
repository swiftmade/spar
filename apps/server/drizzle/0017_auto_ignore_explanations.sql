CREATE TABLE `explanations` (
	`key` text PRIMARY KEY NOT NULL,
	`advisory` text NOT NULL,
	`explanation` text,
	`created_at` integer DEFAULT (unixepoch()) NOT NULL
);
--> statement-breakpoint
ALTER TABLE `findings` ADD `keep_open` integer DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE `packages` ADD `dev` integer DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE `packages` ADD `via` text;--> statement-breakpoint
ALTER TABLE `packages` ADD `used_in` text;