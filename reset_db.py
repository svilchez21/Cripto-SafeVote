import os
import sqlite3
from database import init_databases

# 1. Lista de archivos de bases de datos que utiliza tu app
db_files = ["auth.db", "config.db", "public_keys.db", "private_keys.db", "votes.db"]

print("[LOG] Borrando bases de datos existentes...")
for db in db_files:
    if os.path.exists(db):
        os.remove(db)
        print(f" -> {db} eliminado.")
init_databases()