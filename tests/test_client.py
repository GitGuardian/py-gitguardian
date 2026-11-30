import json
import re
import tarfile
from datetime import date, datetime, timedelta, timezone
from io import BytesIO
from typing import Any, Dict, List, Optional, Tuple, Type
from unittest.mock import Mock, patch

import pytest
import requests
import responses
from marshmallow import ValidationError
from responses import matchers

from pygitguardian import GGClient
from pygitguardian.client import GGClientCallbacks, is_create_ok, is_ok, load_detail
from pygitguardian.config import (
    DEFAULT_BASE_URI,
    DEFAULT_PRE_COMMIT_MESSAGE,
    DEFAULT_PRE_PUSH_MESSAGE,
    DEFAULT_PRE_RECEIVE_MESSAGE,
    DOCUMENT_SIZE_THRESHOLD_BYTES,
    MULTI_DOCUMENT_LIMIT,
)
from pygitguardian.models import (
    AccessLevel,
    AgentActivityResponse,
    AgentInfo,
    AIDiscovery,
    APITokenCreatedResponse,
    APITokensResponse,
    CreateInvitation,
    CreateInvitationParameters,
    CreateTeam,
    CreateTeamInvitation,
    CreateTeamMember,
    CreateTeamMemberParameters,
    CustomTag,
    DeleteMemberParameters,
    Detail,
    HoneytokenResponse,
    HoneytokenWithContextResponse,
    IncidentPermission,
    Invitation,
    JWTResponse,
    JWTService,
    MachineAccessTokenErrorCode,
    MachineEnrollmentResponse,
    MCPActivityBulkResponse,
    MCPActivityRequest,
    MCPActivityResponse,
    MCPConfiguration,
    MCPServer,
    Member,
    MembersParameters,
    MultiScanResult,
    QuotaResponse,
    ScanResult,
    Source,
    SourceParameters,
    Team,
    TeamInvitation,
    TeamInvitationParameters,
    TeamMember,
    TeamMemberParameters,
    TeamSourceParameters,
    TeamsParameters,
    TokenType,
    UpdateMember,
    UpdateTeam,
    UpdateTeamSource,
    UserInfo,
)
from pygitguardian.models_utils import CursorPaginatedResponse

from .conftest import create_client, create_secret_incident_payload, my_vcr
from .fixture_members import (
    EMAIL_PREFIX,
    MANAGER_EMAIL,
    expendable_member,
    fixture_manager,
    fixture_members,
    members_parameters,
)
from .utils import get_source, get_team


FILENAME = ".env"
DOCUMENT = """
    import urllib.request
    url = 'http://jen_barber:correcthorsebatterystaple@cake.gitguardian.com/isreal.json'
    response = urllib.request.urlopen(url)
    consume(response.read())"
"""
EXAMPLE_RESPONSE = """
[{
  "policy_break_count": 1,
  "policies": [
    "Filenames",
    "File extensions",
    "Secrets detection"
  ],
  "policy_breaks": [
    {
      "type": "Basic Auth String",
      "policy": "Secrets detection",
      "matches": [
        {
          "type": "username",
          "match": "jen_barber",
          "index_start": 36,
          "index_end": 45,
          "line_start": 2,
          "line_end": 2
        },
        {
          "type": "password",
          "match": "correcthorsebatterystaple",
          "index_start": 47,
          "index_end": 71,
          "line_start": 2,
          "line_end": 2
        },
        {
          "type": "host",
          "match": "cake.gitguardian.com",
          "index_start": 73,
          "index_end": 92,
          "line_start": 2,
          "line_end": 2
        }
      ]
    }
  ]
},
{
  "policy_break_count": 0,
  "policies": [
    "Filenames",
    "File extensions",
    "Secrets detection"
  ],
  "policy_breaks": []
}

]
"""


@pytest.mark.parametrize(
    "api_key, uri, user_agent, timeout, exception ",
    [
        pytest.param(
            "validapi_keyforsure",
            "http://fake_uri",
            "custom",
            30.0,
            None,
            id="valid prefix",
        ),
        pytest.param(
            "validapi_keyforsure",
            "https://api.gitguardian.com",
            "custom",
            30.0,
            None,
            id="valid - no trailing /",
        ),
        pytest.param(
            "validapi_keyforsure",
            "https://api.gitguardian.com/",
            "custom",
            30.0,
            None,
            id="valid - trailing /",
        ),
        pytest.param(
            "validapi_keyforsure", None, "custom", 30.0, None, id="No baseuri"
        ),
        pytest.param(None, None, "custom", 30.0, TypeError, id="No baseuri"),
        pytest.param(
            "validapi_keyforsure",
            "fake_uri",
            None,
            30.0,
            ValueError,
            id="invalid prefix",
        ),
        pytest.param(
            "validapi_keyforsure",
            "https://api.gitguardian.com/",
            "custom",
            30.0,
            None,
            id="Custom headers",
        ),
        pytest.param(
            "–––––––FILL-ME–––––––––",
            "https://api.gitguardian.com/",
            "None",
            30.0,
            ValueError,
            id="U+2013 dash characters in API key",
        ),
    ],
)
def test_client_creation(
    api_key: str,
    uri: str,
    user_agent: str,
    timeout: float,
    exception: Type[Exception],
):
    if exception is not None:
        with pytest.raises(exception):
            client = GGClient(
                api_key=api_key,
                base_uri=uri,
                user_agent=user_agent,
                timeout=timeout,
            )
    else:
        client = GGClient(
            base_uri=uri,
            api_key=api_key,
            user_agent=user_agent,
            timeout=timeout,
        )

    if exception is None:
        if uri:
            assert client.base_uri == uri
        else:
            assert client.base_uri == DEFAULT_BASE_URI
        assert client.api_key == api_key
        assert client.timeout == timeout
        assert user_agent in client.session.headers["User-Agent"]
        assert client.session.headers["Authorization"] == f"Token {api_key}"


@pytest.mark.parametrize(
    ("base_uries", "version", "endpoints_and_urls"),
    [
        (
            ("https://api.gitguardian.com",),
            "v1",
            (
                ("multiscan", "https://api.gitguardian.com/v1/multiscan"),
                ("scan", "https://api.gitguardian.com/v1/scan"),
            ),
        ),
        (
            (
                "https://gg-onprem-instance.company.com/exposed",
                "https://gg-onprem-instance.company.com/exposed/",
            ),
            "v1",
            (
                (
                    "multiscan",
                    "https://gg-onprem-instance.company.com/exposed/v1/multiscan",
                ),
                ("scan", "https://gg-onprem-instance.company.com/exposed/v1/scan"),
            ),
        ),
    ],
)
def test_client__url_from_endpoint(base_uries, version, endpoints_and_urls):
    for curr_base_uri in base_uries:
        client = GGClient(api_key="validapi_keyforsure", base_uri=curr_base_uri)
        for endpoint, expected_url in endpoints_and_urls:
            assert (
                client._url_from_endpoint(endpoint, version) == expected_url
            ), f"Could not get the expected URL for base_uri=`{curr_base_uri}`"


@my_vcr.use_cassette
def test_health_check(client: GGClient):
    health = client.health_check()
    assert health.status_code == 200
    assert health.detail == "Valid API key."
    assert re.match(r"^v\d+\.\d+\.\d+([-0-9.rc])?$", health.app_version)
    assert re.match(r"^\d+\.\d+\.\d+$", health.secrets_engine_version)
    assert bool(health)
    assert health.success

    assert type(health.to_dict()) == dict
    assert type(health.to_json()) == str


@pytest.mark.parametrize(
    "name, to_scan, expected, has_secrets, has_policy_breaks",
    [
        pytest.param(
            "with_breaks",
            [
                {"document": DOCUMENT},
                {"filename": "normal", "document": "normal"},
            ],
            EXAMPLE_RESPONSE,
            True,
            True,
            id="with_breaks",
        ),
        pytest.param(
            "max_size_array",
            [{"document": "valid"}] * MULTI_DOCUMENT_LIMIT,
            None,
            False,
            False,
            id="max_size_array",
        ),
    ],
)
def test_multi_content_scan(
    client: GGClient,
    name: str,
    to_scan: List[Dict[str, str]],
    expected: str,
    has_secrets: bool,
    has_policy_breaks: bool,
):
    with my_vcr.use_cassette(name + ".yaml"):
        multiscan = client.multi_content_scan(to_scan)

    assert multiscan.status_code == 200
    assert isinstance(multiscan, MultiScanResult)

    assert type(multiscan.to_dict()) == dict
    assert type(multiscan.to_json()) == str
    assert type(repr(multiscan)) == str
    assert type(str(multiscan)) == str
    assert multiscan.has_secrets == has_secrets
    assert multiscan.has_policy_breaks == has_policy_breaks

    if not expected:
        return

    example_dict = json.loads(expected)
    for i, scan_result in enumerate(multiscan.scan_results):
        assert all(elem in example_dict[i]["policies"] for elem in scan_result.policies)
        assert scan_result.policy_break_count == example_dict[i]["policy_break_count"]


@patch("pygitguardian.config.DOCUMENT_SIZE_THRESHOLD_BYTES", 20)
@pytest.mark.parametrize(
    "to_scan, exception, regex",
    [
        pytest.param(
            "a" * (DOCUMENT_SIZE_THRESHOLD_BYTES + 1),
            ValidationError,
            r"file exceeds the maximum allowed size",
            id="too large file",
        ),
    ],
)
def test_content_scan_exceptions(
    client: GGClient, to_scan: str, exception: Type[Exception], regex: str
):
    with pytest.raises(exception, match=regex):
        client.content_scan(to_scan)


@pytest.mark.parametrize(
    "to_scan, exception",
    [
        pytest.param([{"document": "valid"}] * 21, ValueError, id="too large array"),
        pytest.param([("tuple"), {"document": "valid"}], TypeError, id="invalid type"),
    ],
)
def test_multi_content_exceptions(
    client: GGClient, to_scan: List, exception: Type[Exception]
):
    with pytest.raises(exception):
        client.multi_content_scan(to_scan)


@my_vcr.use_cassette
def test_multi_content_not_ok():
    req = [{"document": "valid"}]
    client = GGClient(api_key="invalid")

    obj = client.multi_content_scan(req)

    assert obj.status_code == 401
    assert isinstance(obj, Detail)
    assert obj.detail == "Invalid API key."


@my_vcr.use_cassette
def test_content_not_ok():
    req = {"document": "valid", "filename": "valid"}
    client = GGClient(api_key="invalid")

    obj = client.content_scan(**req)

    assert obj.status_code == 401
    assert isinstance(obj, Detail)
    assert obj.detail == "Invalid API key."


@pytest.mark.parametrize(
    "name, to_scan, policy_break_count, has_secrets, has_policy_breaks",
    [
        pytest.param(
            "secret",
            {"document": DOCUMENT},
            1,
            True,
            True,
            id="secret (deprecated)",
        ),
        pytest.param(
            "secret_validity",
            {"document": DOCUMENT},
            1,
            True,
            True,
            id="secret with validity",
        ),
        pytest.param(
            "document_with_0_bytes",
            {"document": "Hello\0World"},
            0,
            False,
            False,
            id="Document containing a 0 byte",
        ),
        pytest.param(
            "no_breaks",
            {"filename": "normal", "document": "normal"},
            0,
            False,
            False,
            id="no_breaks",
        ),
    ],
)
def test_content_scan(
    client: GGClient,
    name: str,
    to_scan: Dict[str, Any],
    has_secrets: bool,
    has_policy_breaks: bool,
    policy_break_count: int,
):
    with my_vcr.use_cassette(name + ".yaml"):
        scan_result = client.content_scan(**to_scan)
        assert type(repr(scan_result)) == str
        assert type(str(scan_result)) == str
        assert scan_result.status_code == 200
        if isinstance(scan_result, ScanResult):
            assert scan_result.has_secrets == has_secrets
            assert scan_result.has_policy_breaks == has_policy_breaks
            assert scan_result.policy_break_count == policy_break_count
        else:
            pytest.fail("returned should be a ScanResult")

        assert isinstance(scan_result.to_dict(), dict)
        scan_result_json = scan_result.to_json()
        assert isinstance(scan_result_json, str)
        assert isinstance(json.loads(scan_result_json), dict)


@my_vcr.use_cassette
def test_assert_content_type():
    """
    GIVEN a response that's 200 but the content is not JSON
    WHEN is_ok is called
    THEN is_ok should be false
    WHEN load_detail is called
    THEN it should return a Detail object
    """
    client = GGClient(api_key="", base_uri="https://docs.gitguardian.com")
    resp = client.get(endpoint="/img/gg_owl.svg", version=None)
    assert is_ok(resp) is False
    obj = load_detail(resp)
    obj.status_code = resp.status_code
    assert obj.status_code == 200
    assert isinstance(obj, Detail)
    assert str(obj).startswith("200:"), str(obj)


@responses.activate
@pytest.mark.parametrize(
    "body, expected_detail",
    [
        pytest.param('{"detail": "Invalid API key."}', "Invalid API key.", id="detail"),
        pytest.param('{"error": "Forbidden"}', "Forbidden", id="error"),
        pytest.param(
            '{"message": "Forbidden"}', '{"message": "Forbidden"}', id="other"
        ),
        pytest.param('["Forbidden"]', '["Forbidden"]', id="list"),
        pytest.param("<html>Forbidden</html>", "<html>Forbidden</html>", id="not-json"),
        pytest.param('{"detail": null}', '{"detail": null}', id="detail-null"),
        pytest.param('{"detail": ["x"]}', '{"detail": ["x"]}', id="detail-list"),
        pytest.param(
            '{"error": {"code": 401}}', '{"error": {"code": 401}}', id="error-object"
        ),
    ],
)
def test_load_detail_json_error_body(client: GGClient, body: str, expected_detail: str):
    """
    GIVEN a 403 labelled as JSON, as a proxy may send
    WHEN the client scans content
    THEN it returns a Detail, using the response text when there is no detail key
    """
    responses.post(
        url=client._url_from_endpoint("scan", "v1"),
        status=403,
        body=body,
        content_type="application/json",
    )

    obj = client.content_scan("some content")

    assert isinstance(obj, Detail)
    assert obj.status_code == 403
    assert obj.detail == expected_detail


@responses.activate
@pytest.mark.parametrize(
    "body, expected_code",
    [
        pytest.param(
            '{"detail": "Blocked.", "code": "machine_blocked"}',
            "machine_blocked",
            id="code",
        ),
        pytest.param('{"detail": "Forbidden."}', None, id="no-code"),
        pytest.param('{"detail": "Forbidden.", "code": 42}', None, id="code-not-str"),
    ],
)
def test_load_detail_keeps_error_code(
    client: GGClient, body: str, expected_code: Optional[str]
):
    """
    GIVEN a JSON error that may carry a code
    WHEN the client loads its Detail
    THEN the Detail keeps the code when it is a string
    """
    responses.post(
        url=client._url_from_endpoint("scan", "v1"),
        status=403,
        body=body,
        content_type="application/json",
    )

    obj = client.content_scan("some content")

    assert isinstance(obj, Detail)
    assert obj.code == expected_code


@pytest.mark.parametrize(
    "session_headers, extra_headers, expected_headers",
    [
        pytest.param(
            {"session-header": "value"},
            None,
            {"session-header": "value"},
            id="no-additional-headers",
        ),
        pytest.param(
            {"session-header": "value"},
            {"additional-header": "value"},
            {"session-header": "value", "additional-header": "value"},
            id="additional-headers",
        ),
        pytest.param(
            {"session-header": "value", "common-header": "session-value"},
            {"additional-header": "value", "common-header": "add-value"},
            {
                "session-header": "value",
                "additional-header": "value",
                "common-header": "add-value",
            },
            id="priority-additional-headers",
        ),
    ],
)
@responses.activate
def test_extra_headers(
    client: GGClient,
    session_headers: Any,
    extra_headers: Optional[Dict[str, str]],
    expected_headers: Dict[str, str],
):
    """
    GIVEN client's session headers
    WHEN calling any client method with additional headers
    THEN session/method headers should be merged with priority on method headers
    """
    client.session.headers = session_headers

    mock_response = responses.post(
        url=client._url_from_endpoint("multiscan", "v1"),
        content_type="text/plain",
        body="some error",
        status=400,
        match=[matchers.header_matcher(extra_headers)] if extra_headers else [],
    )

    client.multi_content_scan(
        [{"filename": FILENAME, "document": DOCUMENT}],
        extra_headers=extra_headers,
    )
    assert mock_response.call_count == 1

    # Same test for content_scan
    mock_response = responses.post(
        url=client._url_from_endpoint("scan", "v1"),
        content_type="text/plain",
        body="some error",
        status=400,
        match=[matchers.header_matcher(extra_headers)] if extra_headers else [],
    )
    client.content_scan("some_string", extra_headers=extra_headers)
    assert mock_response.call_count == 1


@responses.activate
@pytest.mark.parametrize("all_secrets", (None, True, False))
def test_scan_parameters(client: GGClient, all_secrets):
    """
    GIVEN a ggclient
    WHEN calling content_scan with parameters
    THEN the parameters are passed in the request
    """

    to_match = {}
    if all_secrets is not None:
        to_match["all_secrets"] = all_secrets

    mock_response = responses.post(
        url=client._url_from_endpoint("scan", "v1"),
        status=200,
        match=[matchers.query_param_matcher(to_match)],
    )

    client.content_scan(
        DOCUMENT,
        FILENAME,
        all_secrets=all_secrets,
    )

    assert mock_response.call_count == 1


@responses.activate
@pytest.mark.parametrize("ignore_known_secrets", (None, True, False))
@pytest.mark.parametrize("all_secrets", (None, True, False))
def test_multiscan_parameters(client: GGClient, ignore_known_secrets, all_secrets):
    """
    GIVEN a ggclient
    WHEN calling multi_content_scan with parameters
    THEN the parameters are passed in the request
    """

    to_match = {}
    if ignore_known_secrets is not None:
        to_match["ignore_known_secrets"] = ignore_known_secrets
    if all_secrets is not None:
        to_match["all_secrets"] = all_secrets

    mock_response = responses.post(
        url=client._url_from_endpoint("multiscan", "v1"),
        status=200,
        match=[matchers.query_param_matcher(to_match)],
        json=[
            {
                "policy_break_count": 1,
                "policies": ["pol"],
                "policy_breaks": [
                    {
                        "type": "break",
                        "detector_name": "break",
                        "detector_group_name": "break",
                        "documentation_url": None,
                        "policy": "mypol",
                        "matches": [
                            {
                                "match": "hello",
                                "type": "hello",
                            }
                        ],
                    }
                ],
            }
        ],
    )

    client.multi_content_scan(
        [{"filename": FILENAME, "document": DOCUMENT}],
        ignore_known_secrets=ignore_known_secrets,
        all_secrets=all_secrets,
    )

    assert mock_response.call_count == 1


@responses.activate
def test_scan_and_create_incidents_parameters(client: GGClient):
    """
    GIVEN a ggclient
    WHEN calling scan_and_create_incidents with parameters
    THEN the parameters are passed in the request
    """

    to_match = {}

    mock_response = responses.post(
        url=client._url_from_endpoint("scan/create-incidents", "v1"),
        status=200,
        match=[matchers.query_param_matcher(to_match)],
        json=[
            {
                "policy_break_count": 1,
                "policies": ["pol"],
                "policy_breaks": [
                    {
                        "type": "break",
                        "detector_name": "break",
                        "detector_group_name": "break",
                        "documentation_url": None,
                        "policy": "mypol",
                        "matches": [
                            {
                                "match": "hello",
                                "type": "hello",
                            }
                        ],
                    }
                ],
            }
        ],
    )

    client.scan_and_create_incidents(
        [{"filename": FILENAME, "document": DOCUMENT}],
        source_uuid="123e4567-e89b-12d3-a456-426614174000",
    )

    assert mock_response.call_count == 1


@responses.activate
def test_scan_and_create_incidents_payload_structure(client: GGClient):
    """
    GIVEN a ggclient
    WHEN calling scan_and_create_incidents
    THEN the payload is structured correctly with documents and source_uuid
    """

    documents = [{"filename": FILENAME, "document": DOCUMENT}]
    source_uuid = "123e4567-e89b-12d3-a456-426614174000"

    expected_payload = {
        "documents": [
            {
                "document": DOCUMENT,
                "filename": FILENAME,
            }
        ],
        "source_uuid": source_uuid,
    }

    mock_response = responses.post(
        url=client._url_from_endpoint("scan/create-incidents", "v1"),
        status=200,
        match=[matchers.json_params_matcher(expected_payload)],
        json=[
            {
                "policy_break_count": 0,
                "policies": ["pol"],
                "policy_breaks": [],
            }
        ],
    )

    client.scan_and_create_incidents(documents, source_uuid)

    assert mock_response.call_count == 1


@responses.activate
def test_scan_and_create_incidents_payload_with_location(client: GGClient):
    """
    GIVEN a ggclient
    WHEN calling scan_and_create_incidents with a document location
    THEN the location is included in the payload
    """

    location = {"url": "https://wiki.example.com/my-config-page"}
    documents = [{"filename": FILENAME, "document": DOCUMENT, "location": location}]
    source_uuid = "123e4567-e89b-12d3-a456-426614174000"

    expected_payload = {
        "documents": [
            {
                "document": DOCUMENT,
                "filename": FILENAME,
                "location": location,
            }
        ],
        "source_uuid": source_uuid,
    }

    mock_response = responses.post(
        url=client._url_from_endpoint("scan/create-incidents", "v1"),
        status=200,
        match=[matchers.json_params_matcher(expected_payload)],
        json=[
            {
                "policy_break_count": 0,
                "policies": ["pol"],
                "policy_breaks": [],
            }
        ],
    )

    client.scan_and_create_incidents(documents, source_uuid)

    assert mock_response.call_count == 1


@responses.activate
def test_retrieve_secret_incident(client: GGClient):
    """
    GIVEN a ggclient
    WHEN calling retrieve_secret_incident with parameters
    THEN the parameters are passed in the request
    """

    mock_response = responses.get(
        url=client._url_from_endpoint("incidents/secrets/3759", "v1"),
        status=200,
        match=[matchers.query_param_matcher({"with_occurrences": 20})],
        json=create_secret_incident_payload(),
    )

    result = client.retrieve_secret_incident(3759)

    assert mock_response.call_count == 1
    assert result.id == 3759
    assert result.detector.name == "slack_bot_token"
    assert result.ignore_reason == "test_credential"
    assert result.secret_revoked is False
    assert result.custom_tags == [
        CustomTag(
            id="9df8c1c9-7367-4c77-a0f0-9f2d4b22bdda",
            key="commiter",
            value="leaky mcgee",
        ),
        CustomTag(
            id="1aa3ae34-f9f0-42e1-a687-9fed877a9037",
            key="confrence",
            value="grrcon",
        ),
        CustomTag(
            id="2cade8a1-71ff-46d2-bbe3-c2bf71437ae7",
            key="confrence test",
            value="hacktivity",
        ),
        CustomTag(
            id="3dade8a1-71ff-46d2-bbe3-c2bf71437ae8",
            key="no value",
            value=None,
        ),
    ]


@responses.activate
def test_rate_limit():
    """
    GIVEN a GGClient instance with callbacks
    WHEN calling an API endpoint and we hit a rate-limit
    THEN the client retries after the delay
    AND the `on_rate_limited()` method of the callback is called
    """
    callbacks = Mock(spec=GGClientCallbacks)

    client = create_client(callbacks=callbacks)
    multiscan_url = client._url_from_endpoint("multiscan", "v1")

    rate_limit_response = responses.post(
        url=multiscan_url,
        status=429,
        headers={"Retry-After": "1"},
    )
    normal_response = responses.post(
        url=multiscan_url,
        status=200,
        json=[
            {
                "policy_break_count": 0,
                "policies": ["pol"],
                "policy_breaks": [],
            }
        ],
    )

    result = client.multi_content_scan(
        [{"filename": FILENAME, "document": DOCUMENT}],
    )

    assert rate_limit_response.call_count == 1
    assert normal_response.call_count == 1
    assert isinstance(result, MultiScanResult)
    callbacks.on_rate_limited.assert_called_once_with(1)


@responses.activate
def test_bogus_rate_limit():
    """
    GIVEN a GGClient instance with callbacks
    WHEN calling an API endpoint and we hit a rate-limit
    AND we can't parse the rate-limit value
    THEN the client just returns the error
    AND the `on_rate_limited()` method of the callback is not called
    """
    callbacks = Mock(spec=GGClientCallbacks)

    client = create_client(callbacks=callbacks)
    multiscan_url = client._url_from_endpoint("multiscan", "v1")

    rate_limit_response = responses.post(
        url=multiscan_url,
        status=429,
        headers={"Retry-After": "later"},
    )

    result = client.multi_content_scan(
        [{"filename": FILENAME, "document": DOCUMENT}],
    )

    assert rate_limit_response.call_count == 1
    assert isinstance(result, Detail)
    callbacks.on_rate_limited.assert_not_called()


def test_quota_overview(client: GGClient):
    with my_vcr.use_cassette("quota.yaml"):
        quota_response = client.quota_overview()
        assert type(repr(quota_response)) == str
        assert type(str(quota_response)) == str
        assert quota_response.status_code == 200
        if isinstance(quota_response, QuotaResponse):
            content = quota_response.content
            assert content.count + content.remaining == content.limit
            assert content.limit > 0
            assert 2021 <= content.since.year <= date.today().year
        else:
            pytest.fail("returned should be a QuotaResponse")

        assert isinstance(quota_response.to_dict(), dict)
        quota_response_json = quota_response.to_json()
        assert isinstance(quota_response_json, str)
        assert isinstance(json.loads(quota_response_json), dict)


@pytest.mark.parametrize("method", ["GET", "POST"])
@responses.activate
def test_versions_from_headers(client: GGClient, method):
    """
    GIVEN a GGClient instance
    WHEN an HTTP request to GitGuardian API is made
    THEN the app_version and secrets_engine_version fields are set from the headers of
         the HTTP response
    """
    url = client._url_from_endpoint("endpoint", "v1")
    app_version_value = "1.0"
    secrets_engine_version_value = "2.0"

    mock_response = responses.add(
        method=method,
        url=url,
        headers={
            "X-App-Version": app_version_value,
            "X-Secrets-Engine-Version": secrets_engine_version_value,
        },
    )

    client.request(method=method, endpoint="endpoint")
    assert mock_response.call_count == 1

    assert client.app_version == app_version_value
    assert client.secrets_engine_version == secrets_engine_version_value

    # WHEN making another HTTP call whose response headers does not contain the version
    # fields
    # THEN known version fields remain set
    mock_response = responses.add(method=method, url=url)
    client.request(method=method, endpoint="endpoint")
    assert mock_response.call_count == 1

    assert client.app_version == app_version_value
    assert client.secrets_engine_version == secrets_engine_version_value

    # WHEN creating another GGClient instance
    # THEN it already has the fields set
    other_client = GGClient(api_key="")
    assert other_client.app_version == app_version_value
    assert other_client.secrets_engine_version == secrets_engine_version_value


@responses.activate
@pytest.mark.parametrize("token", ["self", "token"])
def test_api_tokens(client: GGClient, token):
    """
    GIVEN a ggclient
    WHEN calling api_tokens with or without a token
    THEN the method returns the token details
    """
    mock_response = responses.get(
        url=client._url_from_endpoint(f"api_tokens/{token}", "v1"),
        content_type="application/json",
        status=200,
        json={
            "id": "5ddaad0c-5a0c-4674-beb5-1cd198d13360",
            "name": "myTokenName",
            "workspace_id": 42,
            "type": "personal_access_token",
            "status": "revoked",
            "created_at": "2023-05-20T12:40:55.662949Z",
            "last_used_at": "2023-05-24T12:40:55.662949Z",
            "expire_at": None,
            "revoked_at": "2023-05-27T12:40:55.662949Z",
            "member_id": 22015,
            "creator_id": 22015,
            "scopes": ["incidents:read", "scan"],
        },
    )

    result = client.api_tokens(token)

    assert mock_response.call_count == 1
    assert isinstance(result, APITokensResponse)


@responses.activate
def test_api_tokens_error(
    client: GGClient,
):
    """
    GIVEN a ggclient
    WHEN calling api_tokens with an invalid token
    THEN the method returns a Detail object containing the error detail
    """
    mock_response = responses.get(
        url=client._url_from_endpoint("api_tokens/invalid", "v1"),
        content_type="application/json",
        status=400,
        json={
            "detail": "Not authorized",
        },
    )

    result = client.api_tokens(token="invalid")

    assert mock_response.call_count == 1
    assert isinstance(result, Detail)


@responses.activate
def test_api_tokens_non_json_body(client: GGClient):
    """
    GIVEN an api_tokens endpoint answering 200 with a non-JSON body
        (e.g. the dashboard SPA's HTML, served when the instance URL is wrong)
    WHEN calling api_tokens
    THEN it returns a Detail instead of raising a raw JSONDecodeError
    """
    mock_response = responses.get(
        url=client._url_from_endpoint("api_tokens/self", "v1"),
        content_type="text/html",
        status=200,
        body="<!doctype html><html><body>GitGuardian</body></html>",
    )

    result = client.api_tokens()

    assert mock_response.call_count == 1
    assert isinstance(result, Detail)
    assert result.status_code == 200


@responses.activate
def test_create_honeytoken(
    client: GGClient,
):
    """
    GIVEN a ggclient
    WHEN calling create_honeytoken with parameters
    THEN the parameters are passed in the request
    AND the returned honeytoken use the parameters
    """
    mock_response = responses.post(
        url=client._url_from_endpoint("honeytokens", "v1"),
        content_type="application/json",
        status=201,
        json={
            "id": "d45a123f-b15d-4fea-abf6-ff2a8479de5b",
            "name": "honeytoken A",
            "description": "honeytoken used in the repository AA",
            "created_at": "2019-08-22T14:15:22Z",
            "gitguardian_url": "https://dashboard.gitguardian.com/workspace/1/honeytokens/d45a123f-b15d-4fea-abf6-ff2a8479de5b",  # noqa: E501
            "status": "active",
            "triggered_at": "2019-08-22T14:15:22Z",
            "revoked_at": None,
            "open_events_count": 2,
            "type": "AWS",
            "creator_id": 122,
            "revoker_id": None,
            "creator_api_token_id": None,
            "revoker_api_token_id": None,
            "token": {"access_token_id": "AAAA", "secret_key": "BBB"},
            "tags": ["publicly_exposed"],
        },
    )

    result = client.create_honeytoken(
        name="honeytoken A",
        description="honeytoken used in the repository AA",
        type_="AWS",
    )

    assert mock_response.call_count == 1
    assert isinstance(result, HoneytokenResponse)


@responses.activate
def test_create_honeytoken_error(
    client: GGClient,
):
    """
    GIVEN a ggclient
    WHEN calling create_honeytoken with parameters without the right access
    THEN I get a Detail object containing the error detail
    """
    mock_response = responses.post(
        url=client._url_from_endpoint("honeytokens", "v1"),
        content_type="application/json",
        status=400,
        json={
            "detail": "Not authorized",
        },
    )

    result = client.create_honeytoken(
        name="honeytoken A",
        description="honeytoken used in the repository AA",
        type_="AWS",
    )

    assert mock_response.call_count == 1
    assert isinstance(result, Detail)


@responses.activate
def test_create_honeytoken_with_context(
    client: GGClient,
):
    """
    GIVEN a ggclient
    WHEN calling create_honeytoken_with_context with parameters
    THEN the parameters are passed in the request
    AND the returned honeytoken use the parameters
    """
    mock_response = responses.post(
        url=client._url_from_endpoint("honeytokens/with-context", "v1"),
        content_type="application/json",
        status=200,
        json={
            "content": "def return_aws_credentials():\n \
                            aws_access_key_id = XXXXXXXX\n \
                            aws_secret_access_key = XXXXXXXX\n \
                            aws_region = us-west-2,\n \
                            return (aws_access_key_id, aws_secret_access_key, aws_region)\n",
            "filename": "aws.py",
            "language": "python",
            "suggested_commit_message": "Add AWS credentials",
            "honeytoken_id": "d45a123f-b15d-4fea-abf6-ff2a8479de5b",
            "gitguardian_url": "https://dashboard.gitguardian.com/workspace/1/honeytokens/d45a123f-b15d-4fea-abf6-ff2a8479de5b",  # noqa: E501
        },
    )

    result = client.create_honeytoken_with_context(
        name="honeytoken A",
        description="honeytoken used in the repository AA",
        type_="AWS",
        filename="aws.yaml",
    )

    assert mock_response.call_count == 1
    assert isinstance(result, HoneytokenWithContextResponse)


@responses.activate
def test_create_honeytoken_with_context_error(
    client: GGClient,
):
    """
    GIVEN a ggclient
    WHEN calling create_honeytoken_with_context with parameters without the right access
    THEN I get a Detail object containing the error detail
    """
    mock_response = responses.post(
        url=client._url_from_endpoint("honeytokens/with-context", "v1"),
        content_type="application/json",
        status=400,
        json={
            "detail": "Not authorized",
        },
    )

    result = client.create_honeytoken_with_context(
        name="honeytoken A",
        description="honeytoken used in the repository AA",
        type_="AWS",
        filename="aws.yaml",
    )

    assert mock_response.call_count == 1
    assert isinstance(result, Detail)


@responses.activate
def test_create_honeytoken_with_context_non_json_body(client: GGClient):
    """
    GIVEN the honeytoken with-context endpoint answering 2xx with a non-JSON body
    WHEN calling create_honeytoken_with_context
    THEN it returns a Detail instead of raising a raw JSONDecodeError
    """
    mock_response = responses.post(
        url=client._url_from_endpoint("honeytokens/with-context", "v1"),
        content_type="text/html",
        status=200,
        body="<!doctype html><html></html>",
    )

    result = client.create_honeytoken_with_context(
        name="honeytoken A",
        description="honeytoken used in the repository AA",
        type_="AWS",
        filename="aws.yaml",
    )

    assert mock_response.call_count == 1
    assert isinstance(result, Detail)
    assert result.status_code == 200


@responses.activate
def test_create_jwt(
    client: GGClient,
):
    """
    GIVEN a ggclient
    WHEN calling create_jwt
    THEN we receive a token
    """
    mock_response = responses.post(
        url=client._url_from_endpoint("auth/jwt", "v1"),
        match=[
            matchers.json_params_matcher(
                {
                    "audience": "dummy_audience",
                    "audience_type": "hmsl",
                }
            )
        ],
        content_type="application/json",
        status=200,
        json={"token": "dummy_token"},
    )

    result = client.create_jwt("dummy_audience", JWTService.HMSL)

    assert mock_response.call_count == 1
    assert isinstance(result, JWTResponse)
    assert result.token == "dummy_token"


def make_tar_bytes(files: List[Tuple[str, str]]) -> bytes:
    """
    util to generate tars in client tests
    """
    buffer = BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar_file:
        for name, content in files:
            raw_content = content.encode()
            info = tarfile.TarInfo(name=name)
            info.size = len(raw_content)
            tar_file.addfile(info, BytesIO(raw_content))
    buffer.seek(0)
    return buffer.getvalue()


JSON_CONTENT_TYPES = [
    pytest.param("application/json; charset=utf-8", id="charset"),
    pytest.param("Application/JSON", id="case"),
    pytest.param("application/json ; charset=UTF-8", id="spaces"),
]


@pytest.mark.parametrize("content_type", JSON_CONTENT_TYPES)
def test_json_content_type_with_parameters(content_type: str):
    """
    GIVEN a JSON response whose content type has parameters or another case,
    as a proxy or gateway may send
    WHEN is_ok(), is_create_ok() and load_detail() are called
    THEN the response is read as JSON
    """
    resp = Mock()
    resp.headers = {"content-type": content_type}
    resp.json.return_value = {"detail": "Invalid API key."}
    resp.text = '{"detail": "Invalid API key."}'

    resp.status_code = 200
    assert is_ok(resp)
    resp.status_code = 201
    assert is_create_ok(resp)
    resp.status_code = 401
    assert load_detail(resp).detail == "Invalid API key."


@responses.activate
@pytest.mark.parametrize("content_type", JSON_CONTENT_TYPES)
def test_multi_content_scan_json_content_type_with_parameters(
    client: GGClient, content_type: str
):
    """
    GIVEN a scan result sent with a JSON content type that has parameters
    WHEN the client scans content
    THEN it returns the scan result, not a Detail
    """
    responses.post(
        url=client._url_from_endpoint("multiscan", "v1"),
        status=200,
        body='[{"policy_break_count": 0, "policies": [], "policy_breaks": []}]',
        content_type=content_type,
    )

    obj = client.multi_content_scan([{"document": "some content"}])

    assert isinstance(obj, MultiScanResult)


@pytest.mark.parametrize(
    "content_type",
    ["application/problem+json", "application/json-seq", "text/json", "", None],
)
def test_other_content_types_are_not_json(content_type: Optional[str]):
    """
    GIVEN a 200 or 201 response whose content type is not JSON
    WHEN is_ok() and is_create_ok() are called
    THEN they return False
    """
    resp = Mock()
    resp.headers = {"content-type": content_type}

    resp.status_code = 200
    assert not is_ok(resp)
    resp.status_code = 201
    assert not is_create_ok(resp)


def test_is_ok_bad_response():
    """
    GIVEN a 500 response with no content-type header
    WHEN is_ok() is called
    THEN it does not fail
    AND returns false
    """
    resp = Mock()
    resp.headers = {}
    resp.status_code = 500
    resp.text = "Failed"

    assert not is_ok(resp)


@responses.activate
def test_read_metadata_bad_response(client: GGClient):
    """
    GIVEN a /metadata endpoint that returns a 500 error with no content-type
    THEN a call to read_metadata() does not fail
    AND returns a valid Detail instance
    """
    mock_response = responses.get(
        url=client._url_from_endpoint("metadata", "v1"),
        status=500,
        body="Failed",
    )

    detail = client.read_metadata()

    assert mock_response.call_count == 1
    assert detail.status_code == 500
    assert detail.detail == "Failed"


METADATA_RESPONSE_NO_REMEDIATION_MESSAGES = {
    "version": "dev",
    "preferences": {
        "general__maximum_payload_size": 26214400,
    },
    "secret_scan_preferences": {
        "maximum_documents_per_scan": 20,
        "maximum_document_size": 1048576,
    },
}


@responses.activate
def test_read_metadata_no_remediation_message(client: GGClient):
    """
    GIVEN a /metadata endpoint that returns a 200 status code but no remediation message
    THEN a call to read_metadata() does not fail
    AND remediation_message are the default ones
    """
    mock_response = responses.get(
        url=client._url_from_endpoint("metadata", "v1"),
        body=json.dumps(METADATA_RESPONSE_NO_REMEDIATION_MESSAGES),
        content_type="application/json",
    )

    client.read_metadata()

    assert mock_response.call_count == 1
    assert client.remediation_messages.pre_commit == DEFAULT_PRE_COMMIT_MESSAGE
    assert client.remediation_messages.pre_push == DEFAULT_PRE_PUSH_MESSAGE
    assert client.remediation_messages.pre_receive == DEFAULT_PRE_RECEIVE_MESSAGE


@responses.activate
def test_read_metadata_remediation_message(client: GGClient):
    """
    GIVEN a /metadata endpoint that returns a 200 status code with a correct body with remediation message
    THEN a call to read_metadata() does not fail
    AND returns a valid Detail instance
    """
    messages = {
        "pre_commit": "message for pre-commit",
        "pre_push": "message for pre-push",
        "pre_receive": "message for pre-receive",
    }
    mock_response = responses.get(
        content_type="application/json",
        url=client._url_from_endpoint("metadata", "v1"),
        body=json.dumps(
            {
                **METADATA_RESPONSE_NO_REMEDIATION_MESSAGES,
                "remediation_messages": messages,
            }
        ),
    )

    client.read_metadata()

    assert mock_response.call_count == 1
    assert client.remediation_messages.pre_commit == messages["pre_commit"]
    assert client.remediation_messages.pre_push == messages["pre_push"]
    assert client.remediation_messages.pre_receive == messages["pre_receive"]


LIST_MEMBERS_RESPONSE = [
    {
        "id": 3251,
        "name": "Owl",
        "email": "john.smith@example.org",
        "role": "owner",
        "access_level": "owner",
        "active": True,
        "created_at": "2022-04-20T11:07:24.000Z",
        "last_login": "2022-04-20T11:07:24.000Z",
    },
    {
        "id": 3252,
        "name": "Owl",
        "email": "john.smith@example.org",
        "role": "owner",
        "access_level": "owner",
        "active": True,
        "created_at": "2022-04-20T11:07:24.000Z",
        "last_login": "2022-04-20T11:07:24.000Z",
    },
]


@my_vcr.use_cassette("test_list_members.yaml", ignore_localhost=False)
def test_list_members(client: GGClient):
    """
    GIVEN a client
    WHEN calling /members endpoint
    THEN it returns a paginated list of members
    """

    result = client.list_members()

    assert isinstance(result, CursorPaginatedResponse), result


@my_vcr.use_cassette("test_list_members_parameters.yaml", ignore_localhost=False)
def test_search_member(client: GGClient):
    """
    GIVEN a client
    WHEN calling /members endpoint
    AND parameters are passed
    THEN it returns a paginated list of members matching the parameters
    """

    result = client.list_members(MembersParameters(access_level=AccessLevel.MANAGER))

    assert isinstance(result, CursorPaginatedResponse), result
    assert all(member.access_level == AccessLevel.MANAGER for member in result.data)


@my_vcr.use_cassette("test_update_member.yaml", ignore_localhost=False)
def test_update_member(client: GGClient):
    """
    GIVEN the fixture manager of the test workspace
    WHEN calling PATCH /members/{id} endpoint with a payload
    THEN it returns the updated member
    """
    members = client.list_members(members_parameters(access_level=AccessLevel.MANAGER))
    assert isinstance(members, CursorPaginatedResponse), "Could not fetch members"

    manager = fixture_manager(members.data)
    if manager is None:
        pytest.skip(f"{MANAGER_EMAIL} is not a manager, run the setup script")

    result = client.update_member(
        UpdateMember(id=manager.id, access_level=AccessLevel.MEMBER, active=False)
    )

    assert isinstance(result, Member), result

    assert not result.active
    assert result.access_level == AccessLevel.MEMBER


@my_vcr.use_cassette("test_delete_member.yaml", ignore_localhost=False)
def test_delete_member(client: GGClient):
    """
    GIVEN a fixture member of the test workspace
    WHEN calling DELETE /members/{id} endpoint
    THEN the member is deleted
    """
    members = client.list_members(members_parameters(access_level=AccessLevel.MEMBER))
    assert isinstance(members, CursorPaginatedResponse), "Could not fetch members"

    member = expendable_member(members.data)
    if member is None:
        pytest.skip(f"No member left with an email starting with {EMAIL_PREFIX}")

    result = client.delete_member(DeleteMemberParameters(id=member.id))

    assert result is None, result


@my_vcr.use_cassette("test_create_team.yaml", ignore_localhost=False)
def test_create_team(client: GGClient):
    """
    GIVEN a client
    WHEN calling POST /teams endpoint
    THEN a team is created
    """

    result = client.create_team(CreateTeam(name="PyGitGuardian team"))

    assert isinstance(result, Team), result


@my_vcr.use_cassette("test_get_team.yaml", ignore_localhost=False)
def test_get_team(client: GGClient):
    """
    GIVEN a client
    WHEN calling GET /teams/{id} endpoint
    THEN the corresponding team is returned
    """

    # This test would require a team to be created first and its id
    # stored in a config file for this test to simulate a real use case
    team = get_team()
    result = client.get_team(team.id)

    assert isinstance(result, Team), result


@my_vcr.use_cassette("test_update_team.yaml", ignore_localhost=False)
def test_update_team(client: GGClient):
    """
    GIVEN a client
    WHEN calling PATCH /teams endpoint
    THEN the corresponding team is updated
    """

    team = get_team()
    result = client.update_team(
        UpdateTeam(
            id=team.id, name="New PyGitGuardian team", description="New description"
        )
    )

    assert isinstance(result, Team), result

    assert result.name == "New PyGitGuardian team"
    assert result.description == "New description"


@my_vcr.use_cassette("test_list_teams.yaml", ignore_localhost=False)
def test_list_teams(client: GGClient):
    """
    GIVEN a client
    WHEN calling GET /teams endpoint
    THEN a paginated list of teams is returned
    """

    result = client.list_teams()

    assert isinstance(result, CursorPaginatedResponse), result
    assert isinstance(result.data[0], Team)


@my_vcr.use_cassette("test_global_team.yaml", ignore_localhost=False)
def test_global_team(client: GGClient):
    """
    GIVEN a client
    WHEN calling GET /teams endpoint
    AND passing is_global parameter
    THEN the global team is returned
    """

    result = client.list_teams(parameters=TeamsParameters(is_global=True))

    assert isinstance(result, CursorPaginatedResponse), result

    assert all(team.is_global for team in result.data)


@my_vcr.use_cassette("test_delete_team.yaml", ignore_localhost=False)
def test_delete_team(client: GGClient):
    """
    GIVEN a client
    WHEN calling DELETE /teams/{id} endpoint
    THEN the team is deleted
    """

    team = get_team()
    result = client.delete_team(team.id)

    assert result is None


@my_vcr.use_cassette("test_create_team_invitation.yaml", ignore_localhost=False)
def test_create_team_invitation(client: GGClient):
    """
    GIVEN a client
    WHEN calling POST /teams/{id}/invitations endpoint
    THEN an invitation is created
    """

    team = get_team()
    invitation = client.create_invitation(
        CreateInvitation(
            "pygitguardian+create_team_invitation@example.com", AccessLevel.MEMBER
        )
    )

    assert isinstance(invitation, Invitation), invitation.detail

    result = client.create_team_invitation(
        team.id,
        CreateTeamInvitation(
            invitation_id=invitation.id,
            is_team_leader=True,
            incident_permission=IncidentPermission.VIEW,
        ),
    )

    assert isinstance(result, TeamInvitation), result


@my_vcr.use_cassette("test_list_team_invitations.yaml", ignore_localhost=False)
def test_list_team_invitations(client: GGClient):
    """
    GIVEN a client
    WHEN calling GET /teams/{id}/invitations endpoint
    THEN a paginated list of invitations is returned
    """

    team = get_team()
    result = client.list_team_invitations(team.id)

    assert isinstance(result, CursorPaginatedResponse), result
    # This assumes there is at least one team invitation
    assert isinstance(result.data[0], TeamInvitation)


@my_vcr.use_cassette("test_search_team_invitations.yaml", ignore_localhost=False)
def test_search_team_invitations(client: GGClient):
    """
    GIVEN a client
    WHEN calling GET /teams/{id}/invitations endpoint
    AND parameters are passed
    THEN a paginated list of invitations is returned matching the parameters
    """

    team = get_team()
    result = client.list_team_invitations(
        team.id,
        parameters=TeamInvitationParameters(
            incident_permission=IncidentPermission.VIEW
        ),
    )

    assert isinstance(result, CursorPaginatedResponse), result
    assert all(
        invitation.incident_permission == "can_view" for invitation in result.data
    )


@my_vcr.use_cassette("test_delete_team_invitation.yaml", ignore_localhost=False)
def test_delete_team_invitation(client: GGClient):
    """
    GIVEN a client
    WHEN calling DELETE /teams/{id}/invitations/{id} endpoint
    THEN an invitation is deleted
    """

    team = get_team()
    team_invitations = client.list_team_invitations(team.id)
    assert isinstance(
        team_invitations, CursorPaginatedResponse
    ), "Could not fetch team invitations"

    result = client.delete_team_invitation(team.id, team_invitations.data[0].id)

    assert result is None


@my_vcr.use_cassette("test_list_team_members.yaml", ignore_localhost=False)
def test_list_team_members(client: GGClient):
    """
    GIVEN a client
    WHEN calling GET /teams/{id}/members endpoint
    THEN a paginated list of members is returned
    """

    team = get_team()
    result = client.list_team_members(team.id)

    assert isinstance(result, CursorPaginatedResponse), result
    assert isinstance(result.data[0], TeamMember)


@my_vcr.use_cassette("test_search_team_members.yaml", ignore_localhost=False)
def test_search_team_members(client: GGClient):
    """
    GIVEN a client
    WHEN calling GET /teams/{id}/members endpoint
    AND parameters are passed
    THEN a paginated list of members is returned matching the parameters
    """

    team = get_team()

    # Every team should have at least one team leader, but an account without a team
    # will nullify the purpose of this test even though it will pass
    result = client.list_team_members(
        team.id, parameters=TeamMemberParameters(is_team_leader=True)
    )

    assert isinstance(result, CursorPaginatedResponse), result
    assert all(member.is_team_leader for member in result.data)


@my_vcr.use_cassette("test_create_team_member.yaml", ignore_localhost=False)
def test_create_team_member(client: GGClient):
    """
    GIVEN a fixture member outside the first team
    WHEN calling POST /teams/{id}/members endpoint
    THEN a member is created
    """
    members = client.list_members(members_parameters())
    assert isinstance(members, CursorPaginatedResponse), "Could not fetch members"

    team = get_team()
    team_members = client.list_team_members(team.id)
    assert isinstance(
        team_members, CursorPaginatedResponse
    ), "Could not fetch team members from GitGuardian"
    in_team = {team_member.member_id for team_member in team_members.data}

    candidates = [m for m in fixture_members(members.data) if m.id not in in_team]
    if not candidates:
        pytest.skip("Every fixture member is in the team, run the setup script")
    member_to_add = candidates[0]

    result = client.create_team_member(
        team.id,
        CreateTeamMember(member_to_add.id, False, IncidentPermission.FULL_ACCESS),
    )

    assert isinstance(result, TeamMember), result

    assert result.incident_permission == IncidentPermission.FULL_ACCESS


@my_vcr.use_cassette("test_create_team_member_parameters.yaml", ignore_localhost=False)
def test_create_team_member_without_mail(client: GGClient):
    """
    GIVEN a fixture member outside the first team
    WHEN calling POST /teams/{id}/members endpoint
    THEN a member is created
    """
    members = client.list_members(members_parameters())
    assert isinstance(members, CursorPaginatedResponse), "Could not fetch members"

    team = get_team()
    team_members = client.list_team_members(team.id)
    assert isinstance(
        team_members, CursorPaginatedResponse
    ), "Could not fetch team members from GitGuardian"
    in_team = {team_member.member_id for team_member in team_members.data}

    candidates = [m for m in fixture_members(members.data) if m.id not in in_team]
    if not candidates:
        pytest.skip("Every fixture member is in the team, run the setup script")
    member_to_add = candidates[0]

    result = client.create_team_member(
        team.id,
        CreateTeamMember(member_to_add.id, False, IncidentPermission.FULL_ACCESS),
        CreateTeamMemberParameters(send_email=False),
    )

    assert isinstance(result, TeamMember), result


@my_vcr.use_cassette("test_delete_team_member.yaml", ignore_localhost=False)
def test_delete_team_member(client: GGClient):
    """
    GIVEN a fixture member of the first team
    WHEN calling DELETE /teams/{id}/members/{id} endpoint
    THEN a member is deleted
    """
    members = client.list_members(members_parameters())
    assert isinstance(members, CursorPaginatedResponse), "Could not fetch members"
    fixture_ids = {member.id for member in fixture_members(members.data)}

    team = get_team()
    team_members = client.list_team_members(
        team.id, TeamMemberParameters(is_team_leader=False)
    )
    assert isinstance(
        team_members, CursorPaginatedResponse
    ), "Could not fetch team members from GitGuardian"

    candidates = [tm for tm in team_members.data if tm.member_id in fixture_ids]
    if not candidates:
        pytest.skip("No fixture member in the team, run the setup script")
    result = client.delete_team_member(team.id, candidates[0].id)

    assert result is None


@my_vcr.use_cassette("test_list_sources.yaml", ignore_localhost=False)
def test_list_sources(client: GGClient):
    """
    GIVEN a client
    WHEN calling GET /sources endpoint
    THEN a paginated list of sources is returned
    """

    result = client.list_sources()
    assert isinstance(result, CursorPaginatedResponse), result
    assert isinstance(result.data[0], Source)


@my_vcr.use_cassette("test_search_sources.yaml", ignore_localhost=False)
def test_search_sources(client: GGClient):
    """
    GIVEN a client
    WHEN calling GET /sources endpoint
    AND parameters are passed
    THEN a paginated list of sources is returned matching the parameters
    """

    result = client.list_sources(parameters=SourceParameters(type="azure_devops"))

    assert isinstance(result, CursorPaginatedResponse), result
    assert all(source.type == "azure_devops" for source in result.data)


@my_vcr.use_cassette("test_list_teams_sources.yaml", ignore_localhost=False)
def test_list_team_sources(client: GGClient):
    """
    GIVEN a client
    WHEN calling GET /sources endpoint
    THEN a paginated list of sources is returned
    """

    result = client.list_team_sources(get_team().id)
    assert isinstance(result, CursorPaginatedResponse), result

    # This assumes at least one source has been installed and is on the perimeter of a team
    assert isinstance(result.data[0], Source)


@my_vcr.use_cassette("test_search_teams_sources.yaml", ignore_localhost=False)
def test_search_team_sources(client: GGClient):
    """
    GIVEN a client
    WHEN calling GET /sources endpoint
    AND parameters are passed
    THEN a paginated list of sources is returned matching the parameters
    """

    result = client.list_team_sources(
        get_team().id, TeamSourceParameters(type="azure_devops")
    )

    assert isinstance(result, CursorPaginatedResponse), result
    assert all(source.type == "azure_devops" for source in result.data)


@my_vcr.use_cassette("test_delete_team_sources.yaml", ignore_localhost=False)
def test_delete_team_sources(client: GGClient):
    """
    GIVEN a client
    WHEN calling POST /teams/{id}/sources endpoint
    THEN a source is deleted
    """

    team = get_team()
    team_sources = client.list_team_sources(team.id)
    assert isinstance(
        team_sources, CursorPaginatedResponse
    ), "Could not fetch team sources"
    source_to_delete = team_sources.data[0]
    result = client.update_team_source(
        UpdateTeamSource(team.id, [], [source_to_delete.id])
    )

    assert result is None

    team_sources = client.list_team_sources(team.id)
    assert isinstance(team_sources, CursorPaginatedResponse), team_sources
    assert not any(source.id == source_to_delete.id for source in team_sources.data)


@my_vcr.use_cassette("test_add_team_sources.yaml", ignore_localhost=False)
def test_add_team_sources(client: GGClient):
    """
    GIVEN a client
    WHEN calling POST /teams/{id}/sources endpoint
    THEN a source is added
    """

    team = get_team()
    source = get_source()

    result = client.update_team_source(
        UpdateTeamSource(team.id, [source.id], []),
    )

    assert result is None

    team_sources = client.list_team_sources(
        team.id, TeamSourceParameters(type="azure_devops")
    )
    assert isinstance(team_sources, CursorPaginatedResponse), team_sources
    assert any(received_source.id == source.id for received_source in team_sources.data)


@my_vcr.use_cassette("test_list_invitations.yaml", ignore_localhost=False)
def test_list_invitations(client: GGClient):
    """
    GIVEN a client
    WHEN calling GET /invitations endpoint
    THEN a paginated list of invitations is returned
    """

    result = client.list_invitations()
    assert isinstance(result, CursorPaginatedResponse), result
    # This assumes there is at least one invitation sent in the account
    assert isinstance(result.data[0], Invitation)


@my_vcr.use_cassette("test_send_invitation.yaml", ignore_localhost=False)
def test_send_invitation(client: GGClient):
    """
    GIVEN a client
    WHEN calling POST /invitations endpoint
    THEN an invitation is sent
    """

    result = client.create_invitation(
        CreateInvitation(
            email="pygitguardian@example.com", access_level=AccessLevel.MEMBER
        ),
        CreateInvitationParameters(send_email=False),
    )

    assert isinstance(result, Invitation), result

    assert result.email == "pygitguardian@example.com"
    assert result.access_level == AccessLevel.MEMBER


@my_vcr.use_cassette("test_delete_invitation.yaml", ignore_localhost=False)
def test_delete_invitation(client: GGClient):
    """
    GIVEN a client
    WHEN calling DELETE /invitations/{id} endpoint
    THEN the invitation is deleted
    """

    invitations = client.list_invitations()
    assert isinstance(
        invitations, CursorPaginatedResponse
    ), "Could not fetch invitations"

    result = client.delete_invitation(invitations.data[0].id)

    assert result is None


def make_ai_discovery(
    *, machine_id: str, server: str, configuration: str, url: str, agent: str
) -> AIDiscovery:
    """One HTTP server configured for one agent whose hooks are installed."""
    return AIDiscovery(
        user=UserInfo(
            user_email="toto@gitguardian.com",
            hostname="toto-laptop",
            username="toto",
            machine_id=machine_id,
        ),
        discovery_duration=0.5,
        servers=[
            MCPServer(
                name=server,
                configurations=[
                    MCPConfiguration(
                        name=configuration,
                        agent=agent,
                        scope=MCPConfiguration.Scope.USER,
                        transport=MCPConfiguration.Transport.HTTP,
                        url=url,
                    )
                ],
            )
        ],
        agents=[
            AgentInfo(
                name=agent,
                hooks_installed=True,
                hooks_command=f"ggshield hooks install {agent}",
            )
        ],
    )


@my_vcr.use_cassette("test_send_ai_discovery.yaml", ignore_localhost=False)
def test_send_ai_discovery(client: GGClient):
    """
    GIVEN a client
    WHEN calling POST /agent-activity/discovery endpoint
    THEN an AI discovery is sent
    """

    result = client.send_ai_discovery(
        make_ai_discovery(
            machine_id="1234567890",
            server="mcp-server-1",
            configuration="mcp-configuration-1",
            url="https://mcp-server-1.com",
            agent="cursor",
        )
    )

    assert isinstance(result, AIDiscovery), result


@my_vcr.use_cassette("test_log_mcp_activity.yaml", ignore_localhost=False)
def test_log_mcp_activity(client: GGClient):
    """
    GIVEN a client
    WHEN calling POST /agent-activity/mcp-activity endpoint
    THEN an MCP activity is logged
    """

    result = client.log_mcp_activity(
        MCPActivityRequest(
            user=UserInfo(
                user_email="toto@gitguardian.com",
                hostname="toto-laptop",
                username="toto",
                machine_id="1234567890",
            ),
            tool="toto",
            server="https://mcp-server-1.com",
            agent="cursor",
            model="composer-2",
            cwd="/home/user/project",
            input={"foo": "bar"},
        )
    )

    assert isinstance(result, MCPActivityResponse), result


@my_vcr.use_cassette(
    "test_log_mcp_activities_bulk_posts_to_correct_endpoint.yaml",
    ignore_localhost=False,
)
def test_log_mcp_activities_bulk_posts_to_correct_endpoint(
    client: GGClient,
):
    """
    GIVEN a ggclient
    AND an MCP inventory registered through a discovery
    WHEN calling log_mcp_activities_bulk with a list of MCPActivityRequest
    THEN a POST is made to the bulk endpoint
    AND an MCPActivityBulkResponse is returned with ingested/duplicate counts
    """
    machine_id = "pygitguardian-bulk-machine"
    server_url = "https://mcp-server-bulk.com"

    # Bulk ingestion only accepts instances and servers already known from a
    # discovery; a dedicated machine leaves the other tests' inventory untouched.
    discovery = client.send_ai_discovery(
        make_ai_discovery(
            machine_id=machine_id,
            server="mcp-server-bulk",
            configuration="mcp-configuration-bulk",
            url=server_url,
            agent="claude-code",
        )
    )
    assert isinstance(discovery, AIDiscovery), discovery

    recent = datetime.now(timezone.utc) - timedelta(hours=1)
    activities = [
        MCPActivityRequest(
            user=UserInfo(
                hostname="toto-laptop", username="toto", machine_id=machine_id
            ),
            tool=tool,
            # Servers are keyed by their URL, not by the name the discovery reported.
            server=server_url,
            agent="claude-code",
            model="m",
            cwd="/tmp",
            input={},
            timestamp=recent,
        )
        for tool in ("read_file", "write_file")
    ]

    result = client.log_mcp_activities_bulk(activities)

    assert isinstance(result, MCPActivityBulkResponse)
    assert result.ingested == 2
    assert result.duplicates == 0
    assert result.skipped == 0


@my_vcr.use_cassette(
    "test_send_agent_activity_posts_to_correct_endpoint.yaml",
    ignore_localhost=False,
)
def test_send_agent_activity_posts_to_correct_endpoint(
    client: GGClient,
):
    """
    GIVEN a ggclient
    WHEN calling send_agent_activity with a list of opaque record dicts
    THEN a POST is made to the activity endpoint
    AND a AgentActivityResponse is returned with ingested/duplicate counts
    """
    events = [
        {
            "agent_name": "claude-code",
            "source_kind": "session_transcript",
            "source_path": "projects/-p/bc7b2260.jsonl",
            "record_offset": "0",
            "content": '{"type": "user"}',
        },
        {
            "agent_name": "cursor",
            "source_kind": "composer_bubble",
            "source_path": "globalStorage/state.vscdb",
            "record_offset": "bubbleId:abc:xyz",
            "content": '{"role": "assistant"}',
        },
    ]

    user = UserInfo(
        hostname="h", username="u", machine_id="m", user_email="u@example.com"
    )
    result = client.send_agent_activity(events, user)

    assert isinstance(result, AgentActivityResponse)
    assert result.ingested == 2
    assert result.dropped == 0


def test_send_agent_activity_includes_user_in_payload(client: GGClient):
    """
    GIVEN a user (serialised UserInfo) passed to send_agent_activity
    WHEN the request is built
    THEN the POST body carries the user alongside the events
    """
    user = UserInfo(
        hostname="dev-laptop",
        username="dev",
        machine_id="machine-001",
        user_email="dev@example.com",
    )
    events = [
        {
            "agent_name": "claude-code",
            "source_kind": "session_transcript",
            "source_path": "p.jsonl",
            "record_offset": "0",
            "content": "{}",
        }
    ]
    captured = {}

    def _fake_post(endpoint, data=None, **kwargs):
        captured["endpoint"] = endpoint
        captured["data"] = data
        resp = Mock()
        resp.status_code = 200
        resp.headers = {"content-type": "application/json"}
        resp.json.return_value = {"ingested": 1, "dropped": 2}
        return resp

    with patch.object(client, "post", side_effect=_fake_post):
        result = client.send_agent_activity(events, user=user)

    assert captured["endpoint"] == "agent-activity/activity"
    assert captured["data"]["user"] == user.to_dict()
    assert captured["data"]["events"] == events
    assert isinstance(result, AgentActivityResponse)
    assert result.ingested == 1
    assert result.dropped == 2  # parsed; defaults to 0 if the server omits it


@responses.activate
def test_enroll_machine(client: GGClient):
    """
    GIVEN a ggclient with an enrollment token
    WHEN calling enroll_machine
    THEN the machine is sent to the enroll endpoint
    AND the method returns the new machine access token
    """
    mock_response = responses.post(
        url=client._url_from_endpoint("machine-tokens/enroll", "v1"),
        match=[
            matchers.json_params_matcher(
                {
                    "machine_id": "4C4C4544-0042-3510-8052-B4C04F4E3732",
                    "hostname": "alice-mbp",
                    "os": "macOS 15.1",
                    "ggshield_version": "1.40.0",
                    "user_email": "alice@example.com",
                }
            )
        ],
        content_type="application/json",
        status=201,
        json={
            "key": "gg_mat_key",
            "token_id": "5ddaad0c-5a0c-4674-beb5-1cd198d13360",
            "endpoint_id": 42,
            "scopes": ["scan", "endpoints:send"],
            "expire_at": "2027-02-24T12:40:55.662949Z",
        },
    )

    result = client.enroll_machine(
        machine_id="4C4C4544-0042-3510-8052-B4C04F4E3732",
        hostname="alice-mbp",
        os="macOS 15.1",
        ggshield_version="1.40.0",
        user_email="alice@example.com",
    )

    assert mock_response.call_count == 1
    assert isinstance(result, MachineEnrollmentResponse)
    assert result.status_code == 201
    assert result.key == "gg_mat_key"
    assert str(result.token_id) == "5ddaad0c-5a0c-4674-beb5-1cd198d13360"
    assert result.endpoint_id == 42
    assert result.scopes == ["scan", "endpoints:send"]
    assert result.expire_at == datetime(
        2027, 2, 24, 12, 40, 55, 662949, tzinfo=timezone.utc
    )


@responses.activate
def test_enroll_machine_without_expiration(client: GGClient):
    """
    GIVEN a workspace without a machine access token max lifetime
    WHEN calling enroll_machine
    THEN the new machine access token has no expiration date
    """
    responses.post(
        url=client._url_from_endpoint("machine-tokens/enroll", "v1"),
        content_type="application/json",
        status=201,
        json={
            "key": "gg_mat_key",
            "token_id": "5ddaad0c-5a0c-4674-beb5-1cd198d13360",
            "endpoint_id": 42,
            "scopes": ["scan"],
            "expire_at": None,
        },
    )

    result = client.enroll_machine(
        machine_id="machine",
        hostname="host",
        os="linux",
        ggshield_version="1.40.0",
    )

    assert isinstance(result, MachineEnrollmentResponse)
    assert result.expire_at is None


@responses.activate
def test_enroll_machine_timeout(client: GGClient):
    """
    GIVEN an enroll endpoint that does not answer in time
    WHEN calling enroll_machine
    THEN the method returns a Detail with a 504 status code
    """
    responses.post(
        url=client._url_from_endpoint("machine-tokens/enroll", "v1"),
        body=requests.exceptions.ReadTimeout(),
    )

    result = client.enroll_machine(
        machine_id="machine",
        hostname="host",
        os="linux",
        ggshield_version="1.40.0",
    )

    assert isinstance(result, Detail)
    assert result.status_code == 504
    assert result.detail == "The request timed out."


@responses.activate
@pytest.mark.parametrize(
    "status, code",
    [
        pytest.param(403, MachineAccessTokenErrorCode.MACHINE_BLOCKED, id="blocked"),
        pytest.param(
            403,
            MachineAccessTokenErrorCode.MACHINE_ACCESS_TOKEN_LIMIT_REACHED,
            id="limit-reached",
        ),
        pytest.param(
            409,
            MachineAccessTokenErrorCode.MACHINE_ALREADY_ENROLLED,
            id="already-enrolled",
        ),
        pytest.param(
            409,
            MachineAccessTokenErrorCode.MACHINE_ENROLLMENT_IN_PROGRESS,
            id="in-progress",
        ),
    ],
)
def test_enroll_machine_refused(
    client: GGClient, status: int, code: MachineAccessTokenErrorCode
):
    """
    GIVEN an enrollment the API refuses
    WHEN calling enroll_machine
    THEN the method returns a Detail with the code of the refusal
    """
    responses.post(
        url=client._url_from_endpoint("machine-tokens/enroll", "v1"),
        content_type="application/json",
        status=status,
        json={"detail": "Refused.", "code": code.value},
    )

    result = client.enroll_machine(
        machine_id="machine",
        hostname="host",
        os="linux",
        ggshield_version="1.40.0",
    )

    assert isinstance(result, Detail)
    assert result.status_code == status
    assert result.code == code


def _created_api_token_json(type_: str, key: str) -> Dict[str, Any]:
    return {
        "id": "6eebbe1d-6b1d-4785-ccf6-2de209e24471",
        "name": "my-token",
        "workspace_id": 42,
        "type": type_,
        "status": "active",
        "created_at": "2026-11-26T09:12:03.104512Z",
        "last_used_at": None,
        "expire_at": "2027-02-24T09:12:03.104512Z",
        "revoked_at": None,
        "member_id": None,
        "creator_id": None,
        "scopes": ["scan", "endpoints:send"],
        "key": key,
    }


@responses.activate
def test_create_api_token(client: GGClient):
    """
    GIVEN a ggclient with a personal access token
    WHEN calling create_api_token
    THEN the token is created
    AND the method returns the new token with its key
    """
    mock_response = responses.post(
        url=client._url_from_endpoint("api_tokens", "v1"),
        match=[
            matchers.json_params_matcher(
                {
                    "name": "my-token",
                    "type": "personal_access_token",
                    "scopes": ["scan", "endpoints:send"],
                    "lifetime": 30,
                }
            ),
        ],
        content_type="application/json",
        status=201,
        json=_created_api_token_json("personal_access_token", "gg_pat_new_key"),
    )

    result = client.create_api_token(
        name="my-token",
        type_=TokenType.PERSONAL_ACCESS_TOKEN,
        scopes=["scan", "endpoints:send"],
        lifetime=30,
    )

    assert mock_response.call_count == 1
    assert isinstance(result, APITokenCreatedResponse)
    assert result.status_code == 201
    assert result.key == "gg_pat_new_key"
    assert result.type == TokenType.PERSONAL_ACCESS_TOKEN
    assert result.scopes == ["scan", "endpoints:send"]


@responses.activate
def test_create_api_token_renews_machine_access_token(client: GGClient):
    """
    GIVEN a ggclient with a machine access token
    WHEN calling create_api_token with the GGShield-Machine-Id header
    THEN the header is sent
    AND the method returns the renewed token with its key
    """
    mock_response = responses.post(
        url=client._url_from_endpoint("api_tokens", "v1"),
        match=[
            matchers.header_matcher(
                {"GGShield-Machine-Id": "4C4C4544-0042-3510-8052-B4C04F4E3732"}
            ),
            matchers.json_params_matcher(
                {
                    "name": "alice-mbp",
                    "type": "machine_access_token",
                    "scopes": ["scan", "endpoints:send"],
                    "lifetime": 0,
                }
            ),
        ],
        content_type="application/json",
        status=201,
        json=_created_api_token_json("machine_access_token", "gg_mat_new_key"),
    )

    result = client.create_api_token(
        name="alice-mbp",
        type_="machine_access_token",
        scopes=["scan", "endpoints:send"],
        lifetime=0,
        extra_headers={"GGShield-Machine-Id": "4C4C4544-0042-3510-8052-B4C04F4E3732"},
    )

    assert mock_response.call_count == 1
    assert isinstance(result, APITokenCreatedResponse)
    assert result.key == "gg_mat_new_key"
    assert result.type == TokenType.MACHINE_ACCESS_TOKEN


@responses.activate
def test_create_api_token_machine_blocked(client: GGClient):
    """
    GIVEN a machine that a workspace admin blocked
    WHEN calling create_api_token to renew its machine access token
    THEN the method returns a Detail with the machine_blocked code
    """
    responses.post(
        url=client._url_from_endpoint("api_tokens", "v1"),
        content_type="application/json",
        status=403,
        json={
            "detail": "This machine is blocked. Ask a workspace admin to unblock it.",
            "code": "machine_blocked",
        },
    )

    result = client.create_api_token(
        name="host",
        type_=TokenType.MACHINE_ACCESS_TOKEN,
        scopes=["scan"],
        lifetime=0,
        extra_headers={"GGShield-Machine-Id": "machine"},
    )

    assert isinstance(result, Detail)
    assert result.status_code == 403
    assert result.code == MachineAccessTokenErrorCode.MACHINE_BLOCKED


@responses.activate
def test_create_api_token_timeout(client: GGClient):
    """
    GIVEN an api_tokens endpoint that does not answer in time
    WHEN calling create_api_token
    THEN the method returns a Detail with a 504 status code
    """
    responses.post(
        url=client._url_from_endpoint("api_tokens", "v1"),
        body=requests.exceptions.ReadTimeout(),
    )

    result = client.create_api_token(
        name="host",
        type_=TokenType.MACHINE_ACCESS_TOKEN,
        scopes=["scan"],
        lifetime=0,
        extra_headers={"GGShield-Machine-Id": "machine"},
    )

    assert isinstance(result, Detail)
    assert result.status_code == 504
    assert result.detail == "The request timed out."
