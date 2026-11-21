-- Rollback core schema in reverse dependency order.
DROP TABLE IF EXISTS files;
DROP TABLE IF EXISTS client_api_keys;
DROP TABLE IF EXISTS clients;
