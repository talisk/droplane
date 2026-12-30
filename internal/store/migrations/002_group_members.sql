CREATE TABLE release_group_members (
    group_token TEXT NOT NULL REFERENCES release_groups(token) ON DELETE CASCADE ON UPDATE CASCADE,
    release_token TEXT NOT NULL,
    PRIMARY KEY(group_token, release_token)
) WITHOUT ROWID;
CREATE INDEX idx_group_members_release ON release_group_members(release_token);

INSERT INTO release_group_members(group_token, release_token)
SELECT DISTINCT g.token, j.value
FROM release_groups AS g, json_each(g.release_tokens_json) AS j
WHERE j.type = 'text';

CREATE TRIGGER group_members_insert AFTER INSERT ON release_groups
BEGIN
    INSERT INTO release_group_members(group_token, release_token)
    SELECT DISTINCT NEW.token, value FROM json_each(NEW.release_tokens_json) WHERE type = 'text';
END;
CREATE TRIGGER group_members_update AFTER UPDATE OF release_tokens_json ON release_groups
BEGIN
    DELETE FROM release_group_members WHERE group_token = NEW.token;
    INSERT INTO release_group_members(group_token, release_token)
    SELECT DISTINCT NEW.token, value FROM json_each(NEW.release_tokens_json) WHERE type = 'text';
END;
