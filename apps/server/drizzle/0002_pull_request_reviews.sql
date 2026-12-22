CREATE TABLE `pull_request_reviews` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`repository_id` integer NOT NULL,
	`number` integer NOT NULL,
	`comment_id` integer,
	`head_sha` text NOT NULL,
	`run_id` integer NOT NULL,
	`new_count` integer NOT NULL,
	`fixed_count` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`repository_id`) REFERENCES `repositories`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `pull_request_reviews_repository_number` ON `pull_request_reviews` (`repository_id`,`number`);