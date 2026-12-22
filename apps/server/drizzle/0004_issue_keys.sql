ALTER TABLE `findings` ADD `issue_key` text DEFAULT '' NOT NULL;--> statement-breakpoint
UPDATE `findings` SET `issue_key` = CASE
  WHEN `kind` = 'dependency' AND json_extract(`details`, '$.package') IS NOT NULL
    THEN 'dependency:' || coalesce(`file`, '') || ':' || json_extract(`details`, '$.package') || ':' || coalesce(json_extract(`details`, '$.installedVersion'), '')
  ELSE 'single:' || `fingerprint`
END;--> statement-breakpoint
UPDATE `findings` SET `title` = substr(`title`, length(json_extract(`details`, '$.package') || ' ' || json_extract(`details`, '$.installedVersion') || ': ') + 1)
  WHERE `kind` = 'dependency'
    AND `title` LIKE json_extract(`details`, '$.package') || ' ' || json_extract(`details`, '$.installedVersion') || ': %';--> statement-breakpoint
CREATE INDEX `findings_status_repository` ON `findings` (`status`,`repository_id`);--> statement-breakpoint
CREATE INDEX `scan_runs_repository` ON `scan_runs` (`repository_id`);
