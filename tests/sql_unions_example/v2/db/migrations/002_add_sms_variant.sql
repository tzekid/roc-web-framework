-- @description: Additively introduce Sms variant columns on notifications without rebuilding the table

ALTER TABLE notifications ADD COLUMN sms_phone TEXT;
ALTER TABLE notifications ADD COLUMN sms_urgent INTEGER CHECK (sms_urgent IS NULL OR sms_urgent IN (0, 1));
