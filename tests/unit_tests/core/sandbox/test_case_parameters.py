import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from anyrun.connectors import FeedsConnector, LookupConnector, SandboxConnector, YaraLookupConnector
from tests.unit_tests.core.sandbox.wire_helpers import (
    JSON_METHODS,
    OS_CONNECTORS,
    json_body_with_aiohttp,
    json_body_with_requests,
    send_with_aiohttp,
    send_with_requests,
)

CASE_FIELDS = {'caseId', 'newCase', 'viewAsNoCase'}
ANALYSIS_METHODS = {
    'run_file_analysis_async': {'file_content': b'abc', 'filename': 'a.txt'},
    **JSON_METHODS,
}
SELECTIONS = [
    pytest.param({}, {}, {}, id='server-default'),
    pytest.param({'case_id': 'default-case'}, {}, {'caseId': 'default-case'}, id='existing-default'),
    pytest.param({'new_case': True}, {}, {'newCase': True}, id='new-default'),
    pytest.param({'view_as_no_case': True}, {}, {'viewAsNoCase': True}, id='no-case-default'),
    pytest.param({'new_case': False, 'view_as_no_case': False}, {}, {'newCase': False, 'viewAsNoCase': False}, id='false-defaults'),
    pytest.param({'case_id': 'default-case'}, {'case_id': 'other-case'}, {'caseId': 'other-case'}, id='replace-existing'),
    pytest.param({'case_id': 'default-case'}, {'new_case': True}, {'newCase': True}, id='replace-with-new'),
    pytest.param({'case_id': 'default-case'}, {'view_as_no_case': True}, {'viewAsNoCase': True}, id='replace-with-no-case'),
    pytest.param({'new_case': True}, {'case_id': 'other-case'}, {'caseId': 'other-case'}, id='replace-new-with-existing'),
    pytest.param({'view_as_no_case': True}, {'new_case': True}, {'newCase': True}, id='replace-no-case-with-new'),
    pytest.param({'new_case': True}, {'new_case': False}, {'newCase': False}, id='false-clears-default'),
    pytest.param({'case_id': 'default-case'}, {'view_as_no_case': False}, {'viewAsNoCase': False}, id='false-does-not-inherit'),
    pytest.param(
        {'case_id': 'default-case'},
        {'case_id': None, 'new_case': None, 'view_as_no_case': None},
        {'caseId': 'default-case'},
        id='none-inherits',
    ),
    pytest.param(
        {},
        {'case_id': 'case', 'new_case': False, 'view_as_no_case': False},
        {'caseId': 'case', 'newCase': False, 'viewAsNoCase': False},
        id='false-flags-do-not-conflict',
    ),
]
INVALID_SELECTIONS = [
    pytest.param({'case_id': ''}, ValueError, 'case_id', id='empty-id'),
    pytest.param({'case_id': ' \t\n'}, ValueError, 'case_id', id='blank-id'),
    pytest.param({'case_id': 123}, TypeError, 'case_id', id='numeric-id'),
    pytest.param({'case_id': False}, TypeError, 'case_id', id='boolean-id'),
    pytest.param({'new_case': 'true'}, TypeError, 'new_case', id='string-new'),
    pytest.param({'new_case': 1}, TypeError, 'new_case', id='numeric-new'),
    pytest.param({'view_as_no_case': 'false'}, TypeError, 'view_as_no_case', id='string-no-case'),
    pytest.param({'view_as_no_case': 0}, TypeError, 'view_as_no_case', id='numeric-no-case'),
    pytest.param({'case_id': 'case', 'new_case': True}, ValueError, 'Select only one', id='existing-and-new'),
    pytest.param({'case_id': 'case', 'view_as_no_case': True}, ValueError, 'Select only one', id='existing-and-no-case'),
    pytest.param({'new_case': True, 'view_as_no_case': True}, ValueError, 'Select only one', id='new-and-no-case'),
    pytest.param({'case_id': 'case', 'new_case': True, 'view_as_no_case': True}, ValueError, 'Select only one', id='all-selected'),
]


@pytest.mark.parametrize('os_name', OS_CONNECTORS)
@pytest.mark.parametrize('method_name', JSON_METHODS)
@pytest.mark.parametrize('enable_requests', [False, True])
@pytest.mark.parametrize('defaults, override, expected', SELECTIONS)
def test_json_case_selection(os_name, method_name, enable_requests, defaults, override, expected):
    connector = OS_CONNECTORS[os_name]('key', enable_requests=enable_requests, team_id='team', customer_id='customer', **defaults)
    send = json_body_with_requests if enable_requests else json_body_with_aiohttp

    body = send(connector, method_name, **JSON_METHODS[method_name], **override)

    assert {name: body[name] for name in CASE_FIELDS & body.keys()} == expected
    assert all(isinstance(body[name], bool) for name in ('newCase', 'viewAsNoCase') if name in body)
    assert body['teamId'] == 'team'
    assert body['customerId'] == 'customer'


@pytest.mark.parametrize('os_name', OS_CONNECTORS)
@pytest.mark.parametrize('enable_requests', [False, True])
@pytest.mark.parametrize('defaults, override, expected', SELECTIONS)
def test_multipart_case_selection(os_name, enable_requests, defaults, override, expected):
    connector = OS_CONNECTORS[os_name]('key', enable_requests=enable_requests, team_id='team', customer_id='customer', **defaults)
    send = send_with_requests if enable_requests else send_with_aiohttp

    fields = send(connector, file_content=b'abc', filename='a.txt', **override)

    assert {name: fields[name] for name in CASE_FIELDS & fields.keys()} == {
        name: str(value).lower() if isinstance(value, bool) else value for name, value in expected.items()
    }
    assert fields['teamId'] == 'team'
    assert fields['customerId'] == 'customer'
    assert fields['file'] == 'abc'


@pytest.mark.parametrize('os_name', OS_CONNECTORS)
@pytest.mark.parametrize('options, error, message', INVALID_SELECTIONS)
def test_invalid_connector_case_selection(os_name, options, error, message):
    with pytest.raises(error, match=message):
        OS_CONNECTORS[os_name]('key', **options)


@pytest.mark.parametrize('os_name', OS_CONNECTORS)
@pytest.mark.parametrize('method_name', ANALYSIS_METHODS)
@pytest.mark.parametrize('enable_requests', [False, True])
@pytest.mark.parametrize('options, error, message', INVALID_SELECTIONS)
async def test_invalid_override_fails_before_io(os_name, method_name, enable_requests, options, error, message):
    connector = OS_CONNECTORS[os_name]('key', enable_requests=enable_requests, case_id='default-case')
    connector._make_request_async = AsyncMock()
    connector._get_file_payload = AsyncMock()

    with pytest.raises(error, match=message):
        await getattr(connector, method_name)(**ANALYSIS_METHODS[method_name], **options)

    connector._make_request_async.assert_not_awaited()
    connector._get_file_payload.assert_not_awaited()


@pytest.mark.parametrize('os_name', OS_CONNECTORS)
@pytest.mark.parametrize('method_name', ANALYSIS_METHODS)
@pytest.mark.parametrize('override', [{'case_id': 'other'}, {'new_case': True}, {'view_as_no_case': True}])
def test_sync_methods_forward_case_selection(os_name, method_name, override):
    connector = OS_CONNECTORS[os_name]('key', case_id='default-case')
    with patch.object(connector, method_name, new_callable=AsyncMock, return_value='task-id') as submit:
        result = getattr(connector, method_name.removesuffix('_async'))(**ANALYSIS_METHODS[method_name], **override)

    assert result == 'task-id'
    assert {name: submit.call_args.kwargs[name] for name in override} == override


@pytest.mark.parametrize('os_name', OS_CONNECTORS)
@pytest.mark.parametrize('enable_requests', [False, True])
@pytest.mark.parametrize('method_name', ANALYSIS_METHODS)
def test_reruns_use_the_requested_case_selection(os_name, enable_requests, method_name):
    connector = OS_CONNECTORS[os_name]('key', enable_requests=enable_requests, case_id='default-case')
    options = {**ANALYSIS_METHODS[method_name], 'task_rerun_uuid': 'source-task', 'new_case': True}
    if method_name == 'run_file_analysis_async':
        send = send_with_requests if enable_requests else send_with_aiohttp
        body = send(connector, **options)
        assert body['newCase'] == 'true'
    else:
        send = json_body_with_requests if enable_requests else json_body_with_aiohttp
        body = send(connector, method_name, **options)
        assert body['newCase'] is True

    assert body['obj_type'] == 'rerun'
    assert body['task_rerun_uuid'] == 'source-task'
    assert 'caseId' not in body


async def test_concurrent_overrides_do_not_change_each_other_or_connector_defaults():
    connector = SandboxConnector.windows('key', case_id='default-case')
    all_submitted = asyncio.Event()
    submitted = []

    async def submit(*args, json, **kwargs):
        submitted.append(json)
        if len(submitted) == 3:
            all_submitted.set()
        await asyncio.wait_for(all_submitted.wait(), timeout=1)
        return {'data': {'taskid': 'task-id'}}

    connector._make_request_async = AsyncMock(side_effect=submit)
    await asyncio.gather(
        connector.run_url_analysis_async('https://example.com/new', new_case=True),
        connector.run_url_analysis_async('https://example.com/no-case', view_as_no_case=True),
        connector.run_url_analysis_async('https://example.com/default'),
    )
    await connector.run_url_analysis_async('https://example.com/after')

    assert {body['obj_url']: {name: body[name] for name in CASE_FIELDS & body.keys()} for body in submitted} == {
        'https://example.com/new': {'newCase': True},
        'https://example.com/no-case': {'viewAsNoCase': True},
        'https://example.com/default': {'caseId': 'default-case'},
        'https://example.com/after': {'caseId': 'default-case'},
    }


@pytest.mark.parametrize('enable_requests', [False, True])
@pytest.mark.parametrize('method_name', ANALYSIS_METHODS)
async def test_case_selection_works_without_explicit_team_and_with_queueing(enable_requests, method_name):
    connector = SandboxConnector.windows('key', enable_requests=enable_requests, new_case=True)
    response = MagicMock(status=202, status_code=202, headers={})
    payload = {'data': {'queueTaskId': 'queued-task'}}
    response.json = MagicMock(return_value=payload) if enable_requests else AsyncMock(return_value=payload)
    connector._session = MagicMock()
    connector._session.request = AsyncMock(return_value=response)

    with patch('requests.request', return_value=response) as request:
        result = await getattr(connector, method_name)(**ANALYSIS_METHODS[method_name], queue_parallel=True)

    assert result == 'queued-task'
    sent = request.call_args.kwargs if enable_requests else connector._session.request.call_args.kwargs
    if method_name != 'run_file_analysis_async':
        assert sent['json']['newCase'] is True
        assert sent['json']['queue_parallel'] is True
        assert 'teamId' not in sent['json']
    elif enable_requests:
        assert sent['data']['newCase'] == 'true'
        assert sent['data']['queue_parallel'] == 'true'
        assert 'teamId' not in sent['data']
    else:
        fields = {part[0].headers['Content-Disposition']: part[0]._value for part in sent['data']._parts}
        assert fields['form-data; name="newCase"'] == b'true'
        assert fields['form-data; name="queue_parallel"'] == b'true'
        assert not any('name="teamId"' in field for field in fields)


@pytest.mark.parametrize('options', [{'case_id': 'case'}, {'new_case': True}, {'view_as_no_case': True}])
@pytest.mark.parametrize(
    'method_name, arguments',
    [
        ('get_queued_tasks_async', {}),
        ('get_analysis_report_async', {'task_uuid': 'task-id'}),
        ('get_analysis_history_async', {}),
        ('get_user_environment_async', {}),
        ('get_user_presets_async', {}),
    ],
)
async def test_non_submission_requests_do_not_send_case_parameters(options, method_name, arguments):
    connector = SandboxConnector.windows('key', team_id='team', **options)
    response = MagicMock(status=200, headers={})
    response.json = AsyncMock(return_value={'data': {'tasks': []}})
    connector._session = MagicMock()
    connector._session.request = AsyncMock(return_value=response)

    await getattr(connector, method_name)(**arguments)

    for field in ('json', 'data', 'params'):
        assert CASE_FIELDS.isdisjoint(connector._session.request.call_args.kwargs[field] or {})
    assert connector.teamspace_scope == {'teamId': 'team'}


@pytest.mark.parametrize('factory', [LookupConnector, YaraLookupConnector, FeedsConnector])
@pytest.mark.parametrize('options', [{'case_id': 'case'}, {'new_case': True}, {'view_as_no_case': True}])
def test_case_options_are_sandbox_only(factory, options):
    with pytest.raises(TypeError):
        factory('key', **options)
