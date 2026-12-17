#!/usr/bin/env bash
# Copyright (C) 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031). Licensed under GPL-3.0-or-later.
# Start a local MariaDB/MySQL server (if not running) and create the
# WordPress test database and user. Safe to run repeatedly.
set -euo pipefail

DB_NAME="${WP_TESTS_DB_NAME:-wordpress_test}"
DB_USER="${WP_TESTS_DB_USER:-wp}"
DB_PASS="${WP_TESTS_DB_PASSWORD:-wp}"

if ! mysqladmin ping --silent 2>/dev/null; then
	if command -v service >/dev/null; then
		service mariadb start >/dev/null 2>&1 || service mysql start >/dev/null
	fi
	for _ in $(seq 1 30); do
		mysqladmin ping --silent 2>/dev/null && break
		sleep 1
	done
fi

mysql -uroot <<SQL
CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\`;
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
CREATE USER IF NOT EXISTS '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
GRANT ALL ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';
GRANT ALL ON \`${DB_NAME}\`.* TO '${DB_USER}'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL
echo "Test database '${DB_NAME}' ready."
