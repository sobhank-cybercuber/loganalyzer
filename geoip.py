import ipaddress

class GeoIP:
    def __init__(self, db_path=None):
        self.reader = None
        if db_path:
            try:
                import geoip2.database
            except ImportError:
                raise SystemExit("GeoIP needs: pip install geoip2")
            self.reader = geoip2.database.Reader(db_path)

    def lookup(self, ip):
        try:
            if not ipaddress.ip_address(ip).is_global:
                return "private/reserved"
            if not self.reader:
                return "unknown"
            if "City" in self.reader.metadata().database_type:
                r = self.reader.city(ip)
                parts = [r.city.name, r.country.name]
            else:
                parts = [self.reader.country(ip).country.name]
            return ", ".join(p for p in parts if p) or "unknown"
        except Exception:  # hostname, or address not in the database
            return "unknown"


