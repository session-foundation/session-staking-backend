import sqlite3
from contextlib import closing

from ..staking.dataclasses import Registration
from ..log import Log

SELECT_REGISTRATIONS = """
    SELECT r.operator, r.pubkey_bls, r.pubkey_ed25519, r.sig_bls, r.sig_ed25519, r.timestamp,
        b.pubkey_bls381, b.sig_bls381, b.sig_ed25519_v2
    FROM registrations r
    LEFT JOIN registrations_bls381 b USING (pubkey_bls, pubkey_ed25519)
"""


class DBReaderRegistrations:
    def __init__(self, db_path: str, log_level: int, perf: bool = False):
        self.db_path = db_path
        self.log = Log("db_reader", log_level, enable_perf=perf).logger

    def get_registrations(self):
        self.log.perf.start("get_registrations")
        with closing(sqlite3.connect(self.db_path)) as connection:
            with closing(connection.cursor()) as cursor:
                cursor.execute(
                    SELECT_REGISTRATIONS + "ORDER BY r.timestamp DESC"
                )
                registrations = [Registration(*registration) for registration in cursor.fetchall()]
                self.log.debug("Registrations: {}".format(len(registrations)))
                self.log.perf.end("get_registrations")
                return registrations

    def get_registrations_for_operator(self, operator: bytes):
        self.log.perf.start("get_registrations_for_operator")
        with closing(sqlite3.connect(self.db_path)) as connection:
            with closing(connection.cursor()) as cursor:
                cursor.execute(
                    SELECT_REGISTRATIONS + "WHERE r.operator = ? ORDER BY r.timestamp DESC",
                    (operator,),
                )
                registrations = [Registration(*registration) for registration in cursor.fetchall()]
                self.log.debug("Registrations: {}".format(len(registrations)))
                self.log.perf.end("get_registrations_for_operator")
                return registrations

    def get_registrations_by_pubkey(self, pubkey: bytes):
        self.log.perf.start("get_registrations_by_pubkey")
        with closing(sqlite3.connect(self.db_path)) as connection:
            with closing(connection.cursor()) as cursor:
                cursor.execute(
                    SELECT_REGISTRATIONS + "WHERE r.pubkey_ed25519 = ? ORDER BY r.timestamp DESC",
                    (pubkey,),
                )
                registrations = [Registration(*registration) for registration in cursor.fetchall()]
                self.log.debug("Registrations: {}".format(len(registrations)))
                self.log.perf.end("get_registrations_by_pubkey")
                return registrations
