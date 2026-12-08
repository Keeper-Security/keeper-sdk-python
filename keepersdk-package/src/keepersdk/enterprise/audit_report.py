import copy
import dataclasses
import datetime
import enum
import re
import time
from typing import Optional, Union, List, Iterable, Dict, Any, Set, Tuple

from ..authentication import keeper_auth
from .. import errors, utils


@dataclasses.dataclass
class CreatedFilterCriteria:
    from_date: Optional[Union[str, int]] = None
    exclude_from: Optional[bool] = None
    to_date: Optional[Union[str, int]] = None
    exclude_to: Optional[bool] = None


@dataclasses.dataclass
class AuditReportFilter:
    created: Optional[Union[str, CreatedFilterCriteria]] = None
    event_type: Optional[Union[str, int, List[Union[str, int]]]] = None
    keeper_version: Optional[Union[int, List[int]]] = None
    username: Optional[Union[str, List[str]]] = None
    to_username: Optional[Union[str, List[str]]] = None
    ip_address: Optional[Union[str, List[str]]] = None
    record_uid: Optional[Union[str, List[str]]] = None
    shared_folder_uid: Optional[Union[str, List[str]]] = None
    parent_id: Optional[Union[int, List[int]]] = None


class ReportOrder(enum.IntEnum):
    Asc = enum.auto()
    Desc = enum.auto()


def expand_created_preset(preset: str) -> CreatedFilterCriteria:
    today = datetime.date.today()
    from_date: datetime.date
    to_date: datetime.date
    if preset == 'today':
        from_date = today
        to_date = today + datetime.timedelta(days=1)
    elif preset == 'yesterday':
        from_date = today - datetime.timedelta(days=1)
        to_date = today
    elif preset == 'last_7_days':
        from_date = today - datetime.timedelta(days=7)
        to_date = today
    elif preset == 'last_30_days':
        from_date = today - datetime.timedelta(days=30)
        to_date = today
    elif preset == 'month_to_date':
        from_date = datetime.date(year=today.year, month=today.month, day=1)
        to_date = today
    elif preset == 'last_month':
        year = today.year
        month = today.month
        to_date = datetime.date(year=year, month=month, day=1)
        if month == 1:
            month = 12
            year -= 1
        else:
            month -= 1
        from_date = datetime.date(year=year, month=month, day=1)
    elif preset == 'last_year':
        from_date = datetime.date(year=today.year - 1, month=1, day=1)
        to_date = datetime.date(year=today.year, month=1, day=1)
    elif preset == 'year_to_date':
        from_date = datetime.date(year=today.year, month=1, day=1)
        to_date = today
    else:
        raise ValueError(f'Unknown preset {preset}')

    range_filter = CreatedFilterCriteria()
    range_filter.from_date = int(datetime.datetime.combine(from_date, datetime.datetime.min.time()).timestamp())
    range_filter.exclude_from = False
    range_filter.to_date = int(datetime.datetime.combine(to_date, datetime.datetime.min.time()).timestamp())
    range_filter.exclude_to = True
    return range_filter


class AuditReportCommon:
    def __init__(self) -> None:
        self.filter: Optional[AuditReportFilter] = None
        self.order: Optional[ReportOrder] = None
        self.limit: Optional[int] = None
        self.timezone: Optional[str] = None

    def get_timezone(self) -> str:
        if self.timezone is None:
            tt = time.tzname
            if tt:
                if time.daylight < len(tt):
                    return tt[time.daylight]
                else:
                    return tt[0]
            else:
                now = time.time()
                utc_offset = datetime.datetime.fromtimestamp(now) - datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc)
                hours = (utc_offset.days * 24) + (utc_offset.seconds // 60 // 60)
                return f'Etc/GMT{hours:+}'
        else:
            return self.timezone


    def get_filter(self) -> Optional[Dict[str, Any]]:
        if not self.filter:
            return None
        report_filter: Dict[str, Any] = {}
        if self.filter.created is not None:
            if isinstance(self.filter.created, CreatedFilterCriteria):
                created: Dict[str, Any] = {}
                if self.filter.created.from_date is not None:
                    created['min'] = self.filter.created.from_date
                    if self.filter.created.exclude_from is True:
                        created['exclude_min'] = True
                if self.filter.created.to_date is not None:
                    created['max'] = self.filter.created.to_date
                    if self.filter.created.exclude_to is True:
                        created['exclude_max'] = True
                if len(created) > 0:
                    report_filter['created'] = created
            elif isinstance(self.filter.created, str):
                if self.filter.created in ('today', 'yesterday', 'last_7_days', 'last_30_days', 'month_to_date', 'last_month', 'year_to_date', 'last_year'):
                    report_filter['created'] = self.filter.created
                else:
                    raise ValueError(f'Invalid created filter: {self.filter.created}')
        if self.filter.event_type is not None:
            if isinstance(self.filter.event_type, str):
                if self.filter.event_type.isnumeric():
                    report_filter['event_type'] = int(self.filter.event_type)
                else:
                    report_filter['event_type'] = self.filter.event_type
            elif isinstance(self.filter.event_type, int):
                report_filter['event_type'] = self.filter.event_type
            elif isinstance(self.filter.event_type, list):
                report_filter['event_type'] = []
                for x in self.filter.event_type:
                    if isinstance(x, str):
                        if x.isnumeric():
                            report_filter['event_type'].append(int(x))
                        else:
                            report_filter['event_type'].append(x)
                    elif isinstance(x, int):
                        report_filter['event_type'].append(x)
                    else:
                        raise ValueError(f'Invalid event_type filter: {x}')
            else:
                raise ValueError(f'Invalid event type filter: {self.filter.event_type}')
        if self.filter.keeper_version:
            if isinstance(self.filter.keeper_version, (str, int)):
                report_filter['keeper_version'] = self.filter.keeper_version
            else:
                raise ValueError(f'Invalid keeper_version filter: {self.filter.keeper_version}')
        if self.filter.username:
            if isinstance(self.filter.username, (str, list)):
                report_filter['username'] = self.filter.username
            else:
                raise ValueError(f'Invalid username filter: {self.filter.username}')
        if self.filter.to_username:
            if isinstance(self.filter.to_username, (str, list)):
                report_filter['to_username'] = self.filter.to_username
            else:
                raise ValueError(f'Invalid to_username filter: {self.filter.to_username}')
        if self.filter.ip_address:
            if isinstance(self.filter.ip_address, str):
                report_filter['ip_address'] = [self.filter.ip_address]
            elif isinstance(self.filter.ip_address, list):
                report_filter['ip_address'] = self.filter.ip_address
            else:
                raise ValueError(f'Invalid record_uid filter: {self.filter.record_uid}')
        if self.filter.record_uid:
            if isinstance(self.filter.record_uid, (str, list)):
                report_filter['record_uid'] = self.filter.record_uid
            else:
                raise ValueError(f'Invalid record_uid filter: {self.filter.record_uid}')
        if self.filter.shared_folder_uid:
            if isinstance(self.filter.shared_folder_uid, (str, list)):
                report_filter['shared_folder_uid'] = self.filter.shared_folder_uid
            else:
                raise ValueError(f'Invalid shared_folder_uid filter: {self.filter.shared_folder_uid}')
        if self.filter.parent_id:
            if isinstance(self.filter.parent_id, (int, list)):
                report_filter['parent_id'] = self.filter.parent_id
            else:
                raise ValueError(f'Invalid parent_id filter: {self.filter.parent_id}')

        return report_filter if len(report_filter) > 0 else None


class RawAuditReport(AuditReportCommon):
    def __init__(self, auth: keeper_auth.KeeperAuth):
        super().__init__()
        self._auth = auth

    def execute_audit_report(self) -> Iterable[dict]:
        limit: int = self.limit or 50
        if limit == 0:
            yield from iter([])
        is_paginated = limit < 0 or limit > 1000
        report_filter = copy.copy(self.filter) if self.filter else None
        order = self.order
        if order is None:
            order = ReportOrder.Desc
        if is_paginated:
            if report_filter and isinstance(report_filter.created, str):
                report_filter.created = expand_created_preset(report_filter.created)

        timezone = self.get_timezone()

        events_returned = 0
        done = False
        while not done:
            done = True
            if is_paginated:
                if limit <= 0:
                    query_limit = 1000
                else:
                    left = limit - events_returned
                    query_limit = min(1000, left)
            else:
                query_limit = limit
            report_rq = {
                'command': 'get_audit_event_reports',
                'report_type': 'raw',
                'scope': 'enterprise',
                'timezone': timezone,
                'limit': query_limit,
                'order': 'ascending' if self.order == ReportOrder.Asc else 'descending'
            }

            json_filter = self.get_filter()
            if json_filter is not None:
                report_rq['filter'] = json_filter

            report_rs = self._auth.execute_auth_command(report_rq)
            events: Optional[List[Dict[str, Any]]] = report_rs.get('audit_event_overview_report_rows')
            if is_paginated and isinstance(events, list) and len(events) == 1000:
                done = False
                last_event = events[-1]
                ts = int(last_event['created'])
                pos = len(events) - 1
                while pos > 900:
                    e_ts = int(events[pos]['created'])
                    if e_ts == ts:
                        pos -= 1
                    else:
                        break
                if pos > 900:
                    events = events[:pos]
                else:
                    ts += 1
                fd = self.filter
                if fd is None:
                    fd = AuditReportFilter()
                if fd.created is None:
                    fd.created = CreatedFilterCriteria()
                assert(isinstance(fd.created, CreatedFilterCriteria))
                if order == ReportOrder.Asc:
                    fd.created.from_date = ts
                    fd.created.exclude_from = False
                else:
                    fd.created.to_date = ts
                    fd.created.exclude_to = False

            if isinstance(events, list):
                events_returned += len(events)
                yield from events
            else:
                break


SUMMARY_REPORTS = ('hour', 'day', 'week', 'month', 'span')


class SummaryAuditReport(AuditReportCommon):
    def __init__(self, auth: keeper_auth.KeeperAuth):
        super().__init__()
        self._auth = auth
        self._summary_type: str = ''
        self.aggregates: List[str] = []
        self.columns: List[str] = []

    @property
    def summary_type(self) -> str:
        return self._summary_type
    
    @summary_type.setter
    def summary_type(self, value: str):
        if value in SUMMARY_REPORTS:
            self._summary_type = value
        else:
            raise ValueError(f'"{value}" is not a valid summary report type')

    def execute_summary_report(self) -> Iterable[dict]:
        if isinstance(self.limit, int):
            if self.limit <= 0:
                limit = 100
            elif self.limit > 2000:
                limit = 2000
            else:
                limit = self.limit
        else:
            limit = 100

        timezone = self.get_timezone()

        report_rq = {
            'command': 'get_audit_event_reports',
            'report_type': self._summary_type,
            'scope': 'enterprise',
            'timezone': timezone,
            'limit': limit,
        }
        if self.aggregates:
            report_rq['aggregate'] = self.aggregates
        if self.columns:
            report_rq['columns'] = self.columns

        if self.order is not None:
            report_rq['order'] = 'ascending' if self.order == ReportOrder.Asc else 'descending'

        report_filter = self.get_filter()
        if report_filter is not None:
            report_rq['filter'] = report_filter

        report_rs = self._auth.execute_auth_command(report_rq)
        events: Optional[List[Dict[str, Any]]] = report_rs.get('audit_event_overview_report_rows')
        if isinstance(events, list):
            yield from events


class DimAuditReport(AuditReportCommon):
    def __init__(self, auth: keeper_auth.KeeperAuth):
        super().__init__()
        self._auth = auth

    def execute_dimension_report(self, dimension) -> List[dict]:
        dim_rq = {
            'command': 'get_audit_event_dimensions',
            'report_type': 'dim',
            'columns': [dimension],
            'limit': 2000,
            'scope': 'enterprise'
        }
        dim_rs = self._auth.execute_auth_command(dim_rq)

        dimensions = dim_rs['dimensions'][dimension]
        if dimension == 'ip_address':
            for row in dimensions:
                city = row.get('city', '')
                region = row.get('region', '')
                country = row.get('country_code', '')
                if city or region or country:
                    row['geo_location'] = ', '.join((city, region, country))

        return dimensions


RECORD_DETAIL_FIELDS = ('record_title', 'record_url')


def enrich_record_details(
        events: List[Dict[str, Any]],
        *,
        vault_data: Optional[Any] = None,
        enterprise_data: Optional[Any] = None,
        auth: Optional[keeper_auth.KeeperAuth] = None,
        compliance_storage: Optional[Any] = None) -> None:
    """Fill missing ``record_title``/``record_url`` on raw audit events, in place.

    Backs ``audit-report --max-record-details``. The local vault (``VaultData``) is
    checked first. Records it does not hold are looked up in the enterprise
    compliance preliminary data, which needs *enterprise_data* and *auth* and uses
    *compliance_storage* as its cache when given. That lookup is best effort: it
    logs a warning and leaves the events unchanged when it is unavailable (for
    example without the compliance add-on or privilege).
    """
    logger = utils.get_logger()
    unresolved: Set[str] = {
        str(event['record_uid']) for event in events
        if event.get('record_uid') and any(not event.get(field) for field in RECORD_DETAIL_FIELDS)
    }
    if not unresolved:
        return

    details: Dict[str, Dict[str, str]] = {}
    if vault_data is not None:
        for record_uid in list(unresolved):
            try:
                record = vault_data.load_record(record_uid)
            except Exception:
                logger.debug('Unable to load audit record %s from vault', record_uid, exc_info=True)
                continue
            if record is not None:
                details[record_uid] = {
                    'record_title': record.title or '',
                    'record_url': record.extract_url() or '',
                }
                unresolved.discard(record_uid)

    if unresolved and enterprise_data is not None and auth is not None:
        from . import compliance
        try:
            # Audit events can refer to records newer than a still-fresh local
            # compliance cache. Match the .NET audit flow: refresh compliance
            # data before resolving any UID that the local vault could not load.
            generator = compliance.ComplianceReportGenerator(
                enterprise_data, auth,
                compliance.ComplianceReportConfig(rebuild=True, cache_max_age_days=0),
                vault_storage=vault_data.storage if vault_data is not None else None,
                compliance_storage=compliance_storage)
            preliminary = generator.get_preliminary_records()
        except Exception as e:
            logger.warning('Unable to retrieve compliance record details: %s', e)
        else:
            for record_uid in unresolved:
                record_info = preliminary.get(record_uid)
                if record_info is not None:
                    details[record_uid] = {
                        'record_title': record_info.title or '',
                        'record_url': record_info.url or '',
                    }

    for event in events:
        detail = details.get(str(event.get('record_uid') or ''))
        if not detail:
            continue
        for field in RECORD_DETAIL_FIELDS:
            if not event.get(field):
                event[field] = detail.get(field, '')


class AuditReportError(errors.KeeperError):
    """Invalid audit report options."""


CREATED_PRESETS = ('today', 'yesterday', 'last_7_days', 'last_30_days', 'month_to_date', 'last_month',
                   'year_to_date', 'last_year')
SUMMARY_REPORT_TYPES = ('span', 'hour', 'day', 'week', 'month')
RAW_FIELDS = ('created', 'audit_event_type', 'username', 'ip_address', 'keeper_version', 'geo_location')
MISC_FIELDS = (
    'to_username', 'from_username', 'record_uid', 'shared_folder_uid',
    'node', 'role_id', 'team_uid', 'channel', 'status', 'recipient', 'value'
)
DIMENSION_FIELDS: Dict[str, List[str]] = {
    'audit_event_type': ['id', 'name', 'category', 'syslog'],
    'keeper_version': ['version_id', 'type_name', 'version', 'type_category'],
    'ip_address': ['ip_address', 'city', 'region', 'country_code'],
    'geo_location': ['geo_location', 'city', 'region', 'country_code', 'ip_count'],
    'device_type': ['type_name', 'type_category'],
}
# Dimensions derived client-side from another dimension.
VIRTUAL_DIMENSIONS = {
    'geo_location': 'ip_address',
    'device_type': 'keeper_version',
}
UNLICENSED_RAW_LIMIT = 1000
_BETWEEN_PATTERN = re.compile(r"\s*between\s+(\S*)\s+and\s+(.*)", re.IGNORECASE)

# username -> dimension name -> dimension rows
_dimension_cache: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}


def has_audit_reporting(enterprise_data: Any) -> bool:
    """True when the enterprise license includes the Advanced Reporting & Alerts add-on."""
    keeper_license = next(iter(enterprise_data.licenses.get_all_entities()), None)
    if keeper_license and keeper_license.add_ons:
        return any(x.name.lower() == 'enterprise_audit_and_reporting' for x in keeper_license.add_ons)
    return False


def load_audit_dimension(auth: keeper_auth.KeeperAuth, dimension: str) -> Optional[List[Dict[str, Any]]]:
    """Load an audit dimension (distinct values with descriptions), cached per user.

    ``geo_location`` and ``device_type`` are built from ``ip_address`` and
    ``keeper_version``; their rows carry ``ip_addresses`` / ``version_ids``.
    """
    user_cache = _dimension_cache.setdefault(auth.auth_context.username, {})
    if dimension in user_cache:
        return user_cache[dimension]

    dimensions: Optional[List[Dict[str, Any]]] = None
    if dimension in VIRTUAL_DIMENSIONS:
        report_dimensions = load_audit_dimension(auth, VIRTUAL_DIMENSIONS[dimension])
        if report_dimensions:
            if dimension == 'geo_location':
                geo_dim: Dict[str, Any] = {}
                for geo in report_dimensions:
                    location = geo.get('geo_location')
                    ip = geo.get('ip_address')
                    if location and ip:
                        if location in geo_dim:
                            geo_dim[location]['ip_addresses'].append(ip)
                        else:
                            location_entry = copy.copy(geo)
                            location_entry.pop('ip_address', None)
                            location_entry['ip_addresses'] = [ip]
                            geo_dim[location] = location_entry
                dimensions = list(geo_dim.values())
                for geo in dimensions:
                    geo['ip_count'] = len(geo.get('ip_addresses', []))
            elif dimension == 'device_type':
                device_dim: Dict[str, Any] = {}
                for version in report_dimensions:
                    type_id = version.get('type_id')
                    version_id = version.get('version_id')
                    if type_id and version_id:
                        if type_id in device_dim:
                            device_dim[type_id]['version_ids'].append(version_id)
                        else:
                            type_entry = copy.copy(version)
                            type_entry.pop('version_id', None)
                            type_entry['version_ids'] = [version_id]
                            device_dim[type_id] = type_entry
                dimensions = list(device_dim.values())
    else:
        dimensions = list(DimAuditReport(auth).execute_dimension_report(dimension))

    if dimensions:
        user_cache[dimension] = dimensions
    return dimensions


def get_audit_event_types(auth: keeper_auth.KeeperAuth) -> List[Tuple[Any, Any]]:
    """Return ``(event id, event name)`` pairs sorted by ID."""
    event_types = load_audit_dimension(auth, 'audit_event_type') or []
    return sorted(((et.get('id'), et.get('name')) for et in event_types), key=lambda x: x[0] or 0)


def load_syslog_templates(auth: keeper_auth.KeeperAuth) -> Dict[str, str]:
    """Map audit event type name to its syslog message template."""
    templates: Dict[str, str] = {}
    for et in load_audit_dimension(auth, 'audit_event_type') or []:
        name = et.get('name')
        syslog = et.get('syslog')
        if name and syslog:
            templates[name] = syslog
    return templates


def format_event_message(event: Dict[str, Any], templates: Dict[str, str]) -> str:
    """Render an event's syslog message, replacing ``${field}`` with event values."""
    info = templates.get(event.get('audit_event_type') or '')
    if not info:
        return ''
    while True:
        pattern = re.search(r'\${(\w+)}', info)
        if pattern is None:
            return info
        val = event.get(pattern[1])
        if val is None:
            val = '<missing>'
        sp = pattern.span()
        info = info[:sp[0]] + str(val) + info[sp[1]:]


def format_field_value(field: str, value: Any, *, report_type: str = 'raw') -> Any:
    """Convert date fields (epoch seconds) to local date/time values for display."""
    if field in ('created', 'first_created', 'last_created'):
        if isinstance(value, str):
            return value
        if isinstance(value, (int, float)):
            dt = datetime.datetime.fromtimestamp(int(value), tz=datetime.timezone.utc).astimezone(tz=None)
            if report_type in ('day', 'week'):
                return dt.date()
            if report_type == 'month':
                return dt.strftime('%B, %Y')
            if report_type == 'hour':
                return dt.strftime('%Y-%m-%d @%H:00')
            return dt
    return value


def convert_date_filter(value: Any) -> int:
    """Convert a date, datetime, epoch number or ISO string (``YYYY-MM-DD[THH:MM:SSZ]``) to epoch seconds."""
    if isinstance(value, datetime.datetime):
        value = value.timestamp()
    elif isinstance(value, datetime.date):
        value = datetime.datetime.combine(value, datetime.datetime.min.time()).timestamp()
    elif isinstance(value, (int, float)):
        value = float(value)
    elif isinstance(value, str):
        fmt = '%Y-%m-%d' if len(value) <= 10 else '%Y-%m-%dT%H:%M:%SZ'
        value = datetime.datetime.strptime(value, fmt).timestamp()
    return int(value)


def convert_str_or_int(property_name: str, value: Any) -> Union[str, int]:
    if isinstance(value, str):
        return int(value) if value.isdigit() else value
    if isinstance(value, int):
        return value
    raise ValueError(f'Invalid "{property_name}" filter value: {value}')


def get_created_filter_criteria(filter_value: str) -> CreatedFilterCriteria:
    """Parse ``BETWEEN <date> AND <date>`` or a comparison (``>=``, ``<=``, ``>``, ``<``, ``=``)."""
    filter_value = filter_value.strip()
    between = _BETWEEN_PATTERN.match(filter_value)
    if between is not None:
        dt1, dt2, *_ = between.groups()
        return CreatedFilterCriteria(from_date=convert_date_filter(dt1), to_date=convert_date_filter(dt2))

    for prefix in ('>=', '<=', '>', '<', '='):
        if filter_value.startswith(prefix):
            value = convert_date_filter(filter_value[len(prefix):].strip())
            if prefix == '>=':
                return CreatedFilterCriteria(from_date=value)
            if prefix == '<=':
                return CreatedFilterCriteria(to_date=value)
            if prefix == '>':
                return CreatedFilterCriteria(from_date=value, exclude_from=True)
            if prefix == '<':
                return CreatedFilterCriteria(to_date=value, exclude_to=True)

    raise ValueError(f'Invalid created filter value "{filter_value}"')


def build_report_filter(
        auth: keeper_auth.KeeperAuth,
        *,
        created: Optional[str] = None,
        event_type: Optional[Any] = None,
        username: Optional[Any] = None,
        to_username: Optional[Any] = None,
        record_uid: Optional[Any] = None,
        shared_folder_uid: Optional[Any] = None,
        geo_location: Optional[str] = None,
        ip_address: Optional[Any] = None,
        device_type: Optional[str] = None,
        alert_uid: Optional[Any] = None) -> AuditReportFilter:
    """Build an :class:`AuditReportFilter` from user-facing values.

    ``created``: a preset (``CREATED_PRESETS``), ``BETWEEN <date> AND <date>`` or a
    comparison such as ``>=2024-01-01``. ``event_type``: ID(s) or name(s).
    ``geo_location``: ``"[City,][Region,]Country"``; ``device_type``:
    ``"<type>[, <version>]"``. Both resolve to IP addresses / app versions through
    the audit dimensions. Raises ``ValueError`` for invalid values.
    """
    report_filter = AuditReportFilter()
    if isinstance(created, str):
        report_filter.created = created if created in CREATED_PRESETS else get_created_filter_criteria(created)

    if event_type is not None:
        if isinstance(event_type, int):
            report_filter.event_type = event_type
        elif isinstance(event_type, str):
            report_filter.event_type = convert_str_or_int('--event-type', event_type)
        elif isinstance(event_type, (list, set, tuple)):
            report_filter.event_type = [y for y in (convert_str_or_int('--event-type', x) for x in event_type) if y]
        else:
            raise ValueError(f'Invalid "--event-type" filter value: {event_type}')

    for filter_property, property_value in (('username', username), ('to_username', to_username),
                                            ('record_uid', record_uid), ('shared_folder_uid', shared_folder_uid)):
        if property_value is None:
            continue
        if isinstance(property_value, str):
            setattr(report_filter, filter_property, property_value)
        elif isinstance(property_value, (list, set, tuple)):
            setattr(report_filter, filter_property, [str(x) for x in property_value])
        else:
            raise ValueError(f'Invalid "--{filter_property.replace("_", "-")}" filter value: {property_value}')

    if geo_location or ip_address:
        ip_filter: Set[str] = set()
        if isinstance(geo_location, str):
            geo_location_comps = geo_location.split(',')
            country = (geo_location_comps.pop() if geo_location_comps else '').strip().lower()
            if not country:
                raise ValueError('"--geo-location" filter misses country')
            region = (geo_location_comps.pop() if geo_location_comps else '').strip().lower()
            city = (geo_location_comps.pop() if geo_location_comps else '').strip().lower()
            for geo in load_audit_dimension(auth, 'geo_location') or []:
                if geo.get('country_code', '').lower() != country:
                    continue
                if region and geo.get('region', '').lower() != region:
                    continue
                if city and geo.get('city', '').lower() != city:
                    continue
                geo_ips = geo.get('ip_addresses')
                if isinstance(geo_ips, list):
                    ip_filter.update(geo_ips)
            if len(ip_filter) == 0:
                raise ValueError(f'"geo_location" filter: invalid GEO location {geo_location}')

        if ip_address:
            if isinstance(ip_address, str):
                ip_filter.add(ip_address)
            elif isinstance(ip_address, list):
                ip_filter.update(ip_address)
            else:
                raise ValueError(f'"ip_address" filter: invalid value {ip_address}')
        if len(ip_filter) > 0:
            report_filter.ip_address = list(ip_filter)

    if isinstance(device_type, str):
        version_filter: Set[int] = set()
        device_comps = device_type.split(',')
        device_name = (device_comps[0] if len(device_comps) > 0 else '').strip().lower()
        version = (device_comps[1] if len(device_comps) > 1 else '').strip().lower()
        if version and version.find('.') == -1:
            version += '.'
        if not device_name and not version:
            raise ValueError("'device_type' filter: empty")
        for ver in load_audit_dimension(auth, 'device_type') or []:
            if device_name:
                type_name = ver.get('type_name', '').lower()
                type_category = ver.get('type_category', '').lower()
                if not (device_name == type_name or device_name == type_category):
                    continue
            if version and not ver.get('version', '').startswith(version):
                continue
            version_ids = ver.get('version_ids')
            if isinstance(version_ids, list):
                version_filter.update(x for x in version_ids if isinstance(x, int))
        if len(version_filter) == 0:
            raise ValueError('"device_type" filter: no events')
        report_filter.keeper_version = list(version_filter)

    if alert_uid:
        parent_id: Optional[Union[int, List[int]]] = None
        if isinstance(alert_uid, int):
            parent_id = alert_uid
        elif isinstance(alert_uid, str):
            if not alert_uid.isnumeric():
                raise ValueError(f'"alert_uid" filter invalid value: {alert_uid}')
            parent_id = int(alert_uid)
        elif isinstance(alert_uid, list):
            parent_id = []
            for a in alert_uid:
                if isinstance(a, int):
                    parent_id.append(a)
                elif isinstance(a, str) and a.isnumeric():
                    parent_id.append(int(a))
                else:
                    raise ValueError(f'"alert_uid" filter invalid value: {a}')
        if parent_id:
            report_filter.parent_id = parent_id

    return report_filter


@dataclasses.dataclass
class AuditReportOptions:
    """Options for :func:`generate_audit_report`.

    ``report_type``: ``'raw'``, ``'dim'`` or a summary type (``SUMMARY_REPORT_TYPES``).
    Filter fields take the values accepted by :func:`build_report_filter`.
    """
    report_type: str
    report_format: str = 'message'      # raw reports: 'message' or 'fields'
    columns: Optional[List[str]] = None  # dim: one dimension; summary: break-down columns
    aggregates: Optional[List[str]] = None
    timezone: Optional[str] = None
    limit: Optional[int] = None
    order: Optional[str] = None          # 'asc' or 'desc'
    created: Optional[str] = None
    event_type: Optional[Any] = None
    username: Optional[Any] = None
    to_username: Optional[Any] = None
    record_uid: Optional[Any] = None
    shared_folder_uid: Optional[Any] = None
    geo_location: Optional[str] = None
    ip_address: Optional[Any] = None
    device_type: Optional[str] = None
    max_record_details: bool = False     # raw reports: add record title/URL
    patterns: Optional[List[str]] = None  # row filter, see utils.filter_report_rows
    use_regex: bool = False
    match_all: bool = False


@dataclasses.dataclass
class AuditReportResult:
    """Report column names (event property names) and rows."""
    fields: List[str]
    rows: List[List[Any]]


def _build_options_filter(auth: keeper_auth.KeeperAuth, options: AuditReportOptions) -> AuditReportFilter:
    return build_report_filter(
        auth, created=options.created, event_type=options.event_type, username=options.username,
        to_username=options.to_username, record_uid=options.record_uid,
        shared_folder_uid=options.shared_folder_uid, geo_location=options.geo_location,
        ip_address=options.ip_address, device_type=options.device_type)


REPORT_FORMATS = ('message', 'fields')
REPORT_ORDERS = ('asc', 'desc')
REPORT_AGGREGATES = ('occurrences', 'first_created', 'last_created')


def _validate_options(options: AuditReportOptions) -> None:
    if options.report_format not in REPORT_FORMATS:
        raise AuditReportError(f'Invalid report format: {options.report_format}')
    if options.order is not None and options.order not in REPORT_ORDERS:
        raise AuditReportError(f'Invalid order: {options.order}')
    aggregates = [options.aggregates] if isinstance(options.aggregates, str) else options.aggregates or []
    invalid = [x for x in aggregates if x not in REPORT_AGGREGATES]
    if invalid:
        raise AuditReportError(f'Invalid aggregate(s): {", ".join(map(str, invalid))}')


def _report_order(order: Optional[str]) -> Optional[ReportOrder]:
    if order == 'asc':
        return ReportOrder.Asc
    if order == 'desc':
        return ReportOrder.Desc
    return None


def generate_audit_report(
        auth: keeper_auth.KeeperAuth,
        enterprise_data: Any,
        options: AuditReportOptions,
        *,
        vault_data: Optional[Any] = None,
        compliance_storage: Optional[Any] = None) -> AuditReportResult:
    """Run an audit report and return its fields and rows.

    Raw and summary reports need the Advanced Reporting & Alerts add-on; without it a
    raw report returns up to 1000 events from the last 30 days and ignores filters.
    ``vault_data``/``compliance_storage`` are used by ``options.max_record_details``
    (see :func:`enrich_record_details`). Raises :class:`AuditReportError` for invalid
    options and ``ValueError`` for invalid filter values.
    """
    _validate_options(options)
    report_type = options.report_type
    if report_type == 'dim':
        fields, rows = _dimension_report(auth, options)
    elif report_type == 'raw':
        fields, rows = _raw_report(auth, enterprise_data, options, vault_data, compliance_storage)
    elif report_type in SUMMARY_REPORT_TYPES:
        fields, rows = _summary_report(auth, enterprise_data, options)
    else:
        raise AuditReportError(f'Invalid report type: {report_type}')
    rows = utils.filter_report_rows(rows, options.patterns, use_regex=options.use_regex,
                                    match_all=options.match_all)
    return AuditReportResult(fields=fields, rows=rows)


def _dimension_report(auth: keeper_auth.KeeperAuth, options: AuditReportOptions) -> Tuple[List[str], List[List[Any]]]:
    columns = options.columns
    if not isinstance(columns, list):
        raise AuditReportError("'columns' parameter is missing")
    if len(columns) != 1:
        raise AuditReportError('"dim" reports expect one "columns" parameter')
    column = columns[0]
    fields = list(DIMENSION_FIELDS.get(column, [column]))
    rows: List[List[Any]] = []
    for dim in load_audit_dimension(auth, column) or []:
        if isinstance(dim, dict):
            rows.append([dim.get(x) for x in fields])
        else:
            rows.append([dim])
    return fields, rows


def _raw_report(auth: keeper_auth.KeeperAuth, enterprise_data: Any, options: AuditReportOptions,
                vault_data: Optional[Any], compliance_storage: Optional[Any]) -> Tuple[List[str], List[List[Any]]]:
    raw_report = RawAuditReport(auth)
    if has_audit_reporting(enterprise_data):
        raw_report.filter = _build_options_filter(auth, options)
        if isinstance(options.limit, int):
            raw_report.limit = options.limit
        raw_report.order = _report_order(options.order)
    else:
        raw_report.limit = UNLICENSED_RAW_LIMIT
        raw_report.filter = AuditReportFilter(created='last_30_days')
    raw_report.timezone = options.timezone

    fields: List[str] = list(RAW_FIELDS)
    misc_fields: Set[str] = set()
    templates: Optional[Dict[str, str]] = None
    if options.report_format == 'message':
        fields.append('message')
        templates = load_syslog_templates(auth)
    else:
        misc_fields.update(MISC_FIELDS)
        if options.max_record_details:
            fields.extend(RECORD_DETAIL_FIELDS)

    events = list(raw_report.execute_audit_report())
    if options.max_record_details:
        # Also feeds ${record_title} / ${record_url} in syslog messages.
        enrich_record_details(events, vault_data=vault_data, enterprise_data=enterprise_data, auth=auth,
                              compliance_storage=compliance_storage)

    rows: List[List[Any]] = []
    for event in events:
        if misc_fields:
            new_fields = misc_fields.intersection(event.keys())
            if new_fields:
                fields.extend(new_fields)
                misc_fields.difference_update(new_fields)
        row: List[Any] = []
        for field in fields:
            if field == 'message':
                row.append(format_event_message(event, templates or {}))
            else:
                row.append(format_field_value(field, event.get(field), report_type='raw'))
        rows.append(row)
    return fields, rows


def _summary_report(auth: keeper_auth.KeeperAuth, enterprise_data: Any,
                    options: AuditReportOptions) -> Tuple[List[str], List[List[Any]]]:
    if not has_audit_reporting(enterprise_data):
        raise AuditReportError('Audit Reporting addon is not enabled')
    summary_report = SummaryAuditReport(auth)
    summary_report.summary_type = options.report_type
    summary_report.filter = _build_options_filter(auth, options)
    if isinstance(options.limit, int):
        if not (0 <= options.limit <= 2000):
            raise AuditReportError(f'Invalid "limit" value: {options.limit}')
        summary_report.limit = options.limit
    summary_report.order = _report_order(options.order)
    summary_report.timezone = options.timezone

    columns = options.columns
    if not columns:
        raise AuditReportError('"columns" parameter cannot be empty')
    if isinstance(columns, str):
        columns = [columns]
    elif not isinstance(columns, list):
        raise AuditReportError(f'Invalid "columns" value: {columns}')
    summary_report.columns = list(columns)

    aggregates = options.aggregates
    if not aggregates:
        aggregates = ['occurrences']
    elif isinstance(aggregates, str):
        aggregates = [aggregates]
    elif not isinstance(aggregates, list):
        raise AuditReportError(f'Invalid "aggregates" value: {aggregates}')
    summary_report.aggregates = list(aggregates)

    fields = list(aggregates)
    if options.report_type != 'span':
        fields.append('created')
    fields.extend(columns)

    rows = [[format_field_value(field, event.get(field), report_type=options.report_type) for field in fields]
            for event in summary_report.execute_summary_report()]
    return fields, rows
