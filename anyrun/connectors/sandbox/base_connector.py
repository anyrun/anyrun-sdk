import json
import os
import time
from collections.abc import AsyncIterator, Iterator
from typing import Literal, Optional, Union
from uuid import UUID

import aiofiles
import aiohttp
import requests

from anyrun.connectors.base_connector import AnyRunConnector
from anyrun.utils.config import Config
from anyrun.utils.exceptions import RunTimeException
from anyrun.utils.utility_functions import drop_empty_values, execute_async_iterator, execute_synchronously


class BaseSandboxConnector(AnyRunConnector):
    """
    Provides ANY.RUN TI Yara Lookup endpoints management.
    Uses aiohttp library for the asynchronous calls
    """

    def __init__(
        self,
        api_key: str,
        integration: str = Config.PUBLIC_INTEGRATION,
        trust_env: bool = False,
        verify_ssl: Optional[str] = None,
        proxy: Optional[str] = None,
        proxy_username: Optional[str] = None,
        proxy_password: Optional[str] = None,
        connector: Optional[aiohttp.BaseConnector] = None,
        timeout: int = Config.DEFAULT_REQUEST_TIMEOUT_IN_SECONDS,
        enable_requests: bool = False,
        root_url: Optional[str] = Config.DEFAULT_ROOT_URL,
        team_id: Optional[str] = None,
        customer_id: Optional[str] = None,
        case_id: Optional[str] = None,
        *,
        new_case: Optional[bool] = None,
        view_as_no_case: Optional[bool] = None,
    ) -> None:
        """
        :param api_key: ANY.RUN API-KEY without a prefix.
        :param integration: Name of the integration.
        :param trust_env: Trust environment settings for proxy configuration.
        :param verify_ssl: Enable/disable SSL verification option.
        :param proxy: Proxy url. Example: http://<host>:<port>.
        :param proxy_username: Proxy username.
        :param proxy_password: Proxy password.
        :param connector: A custom aiohttp connector.
        :param timeout: Override the session’s timeout.
        :param enable_requests: Use requests.request to make api calls. May block the event loop.
        :param root_url: Root url.
        :param team_id: Teamspace team identifier. Applied to every request made by the connector.
        :param customer_id: Teamspace customer identifier. Applied to every request made by the connector.
        :param case_id: Default existing TeamSpace case for analysis submissions.
        :param new_case: Create a new ordinary case for each analysis when True.
        :param view_as_no_case: Place analyses under "No case" when True (also the server default).
            Select at most one of case_id, new_case=True or view_as_no_case=True.
        """
        self._case_parameters = self._validate_case_parameters(case_id, new_case, view_as_no_case)
        super().__init__(
            api_key=api_key,
            integration=integration,
            trust_env=trust_env,
            verify_ssl=verify_ssl,
            proxy=proxy,
            proxy_username=proxy_username,
            proxy_password=proxy_password,
            connector=connector,
            timeout=timeout,
            enable_requests=enable_requests,
            root_url=root_url,
            team_id=team_id,
            customer_id=customer_id,
        )

    @staticmethod
    def _validate_case_parameters(
        case_id: Optional[str], new_case: Optional[bool], view_as_no_case: Optional[bool]
    ) -> dict[str, Union[str, bool]]:
        if case_id is not None:
            if not isinstance(case_id, str):
                raise TypeError('case_id must be a string or None')
            if not case_id.strip():
                raise ValueError('case_id must not be empty or whitespace')

        for name, value in (('new_case', new_case), ('view_as_no_case', view_as_no_case)):
            if value is not None and not isinstance(value, bool):
                raise TypeError(f'{name} must be a boolean or None')

        if sum((case_id is not None, new_case is True, view_as_no_case is True)) > 1:
            raise ValueError('Select only one of case_id, new_case=True or view_as_no_case=True')

        return {
            name: value
            for name, value in (('caseId', case_id), ('newCase', new_case), ('viewAsNoCase', view_as_no_case))
            if value is not None
        }

    def _resolve_case_parameters(
        self,
        case_id: Optional[str],
        new_case: Optional[bool],
        view_as_no_case: Optional[bool],
        *,
        multipart: bool = False,
    ) -> dict[str, Union[str, bool]]:
        if case_id is None and new_case is None and view_as_no_case is None:
            parameters = self._case_parameters.copy()
        else:
            parameters = self._validate_case_parameters(case_id, new_case, view_as_no_case)

        if multipart:
            return {name: str(value).lower() if isinstance(value, bool) else value for name, value in parameters.items()}
        return parameters

    def check_authorization(self) -> dict:
        """
        Makes a request to check the validity of the API key.
        The request does not consume the license

        return: Verification status
        """
        return execute_synchronously(self.check_authorization_async)

    async def check_authorization_async(self) -> dict:
        """
        Makes a request to check the validity of the API key.
        The request does not consume the license

        return: Verification status
        """
        await self.get_analysis_history_async()
        return {'status': 'ok', 'description': 'Successful credential verification'}

    def get_analysis_history(self, team: bool = False, skip: int = 0, limit: int = 25) -> list[Optional[dict]]:
        """
        Returns last tasks from the user's history and their basic information

        :param team: Leave this field blank to get your history or specify to get team history
        :param skip: Skip the specified number of tasks
        :param limit: Specify the number of tasks in the result set (not more than 100).
        :return: The list of tasks
        """
        return execute_synchronously(self.get_analysis_history_async, team, skip, limit)

    async def get_analysis_history_async(self, team: bool = False, skip: int = 0, limit: int = 25) -> list[Optional[dict]]:
        """
        Returns last tasks from the user's history and their basic information

        :param team: Leave this field blank to get your history or specify to get team history
        :param skip: Skip the specified number of tasks
        :param limit: Specify the number of tasks in the result set (not more than 100).
        :return: The list of tasks
        """
        url = f'{self.ANY_RUN_API_URL}/analysis'
        body = {'team': str(team).lower(), 'skip': skip, 'limit': limit}

        response_data = await self._make_request_async('GET', url, params=body, scoped=False)
        return response_data.get('data').get('tasks')

    def get_analysis_report(
        self,
        task_uuid: Union[UUID, str],
        report_format: Literal['json', 'ioc', 'html', 'stix', 'misp', 'brief', 'tier1', 'tier1-html', 'ai'] = 'json',
        filepath: Optional[str] = None,
        ioc_reputation: Literal['all', 'suspicious', 'malicious'] = 'suspicious',
    ) -> Union[dict, list[dict], str]:
        """
        Returns a submission analysis report by task ID.
        If **filepath** option is specified, dumps report to the file instead

        :param task_uuid: Task uuid
        :param report_format: Supports json, html, stix, misp, ioc, brief
        :param filepath: Path to file
        :param ioc_reputation: Receive IOCs with specified reputation. "all" -> Unknown, Suspicious and Malicious IOCs,
            "suspicious" -> Suspicious and Malicious IOCs, "malicious" -> only Malicious IOCs.
            Works only with format=iocs.
        :return: Complete report in specified format
        """
        return execute_synchronously(
            self.get_analysis_report_async,
            task_uuid,
            report_format,
            filepath,
            ioc_reputation,
        )

    async def get_analysis_report_async(
        self,
        task_uuid: Union[UUID, str],
        report_format: Literal['json', 'ioc', 'html', 'stix', 'misp', 'brief', 'tier1', 'tier1-html', 'ai'] = 'json',
        filepath: Optional[str] = None,
        ioc_reputation: Literal['all', 'suspicious', 'malicious'] = 'suspicious',
    ) -> Union[dict, list[dict], str, None]:
        """
        Returns a submission analysis report by task ID.
        If **filepath** option is specified, dumps report to the file instead

        :param task_uuid: Task uuid
        :param report_format: Supports json, html, stix, misp, ioc, brief
        :param filepath: Path to file
        :param ioc_reputation: Receive IOCs with specified reputation. "all" -> Unknown, Suspicious and Malicious IOCs,
            "suspicious" -> Suspicious and Malicious IOCs, "malicious" -> only Malicious IOCs.
            Works only with format=iocs.
        :return: Complete report in specified format
        """
        if report_format == 'json':
            url = f'{self.ANY_RUN_API_URL}/analysis/{task_uuid}'
            response_data = await self._make_request_async('GET', url)
        elif report_format == 'ioc':
            url = f'{self.ANY_RUN_REPORT_URL}/{task_uuid}/ioc/json'
            response_data = await self._make_request_async('GET', url)
            if ioc_reputation != 'all':
                response_data = await self._prepare_iocs(response_data, ioc_reputation)
        elif report_format == 'html':
            url = f'{self.ANY_RUN_REPORT_URL}/{task_uuid}/summary/html'
            response = await self._make_request_async('GET', url, parse_response=False)
            response_data = await self._read_content_stream(response)
        elif report_format == 'brief':
            url = f'{self.ANY_RUN_REPORT_URL}/{task_uuid}/summary/brief'
            response_data = await self._make_request_async('GET', url)
        elif report_format == 'tier1-html':
            url = f'{self.ANY_RUN_REPORT_URL}/{task_uuid}/summary/tier1-html'
            response = await self._make_request_async('GET', url, parse_response=False)
            response_data = await self._read_content_stream(response)
        elif report_format == 'ai':
            url = f'{self.ANY_RUN_REPORT_URL}/{task_uuid}/ai'
            response_data = await self._make_request_async('GET', url)
        else:
            url = f'{self.ANY_RUN_REPORT_URL}/{task_uuid}/summary/{report_format}'
            response_data = await self._make_request_async('GET', url)

        if filepath:
            await self._dump_response_content(response_data, filepath, task_uuid, report_format)
            return None

        return response_data

    def add_time_to_task(self, task_uuid: Union[UUID, str]) -> dict:
        """
        Adds 60 seconds of execution time to an active task. The task must belong to the current user

        :param task_uuid: Task uuid
        :return: API response json
        """
        return execute_synchronously(self.add_time_to_task_async, task_uuid)

    async def add_time_to_task_async(self, task_uuid: Union[UUID, str]) -> dict:
        """
        Adds 60 seconds of execution time to an active task. The task must belong to the current user

        :param task_uuid: Task uuid
        :return: API response json
        """
        url = f'{self.ANY_RUN_API_URL}/analysis/addtime/{task_uuid}'
        return await self._make_request_async('PATCH', url)

    def stop_task(self, task_uuid: Union[UUID, str]) -> dict:
        """
        Stops running task. The task must belong to the current user

        :param task_uuid: Task uuid
        :return: API response json
        """
        return execute_synchronously(self.stop_task_async, task_uuid)

    async def stop_task_async(self, task_uuid: Union[UUID, str]) -> dict:
        """
        Stops running task. The task must belong to the current user

        :param task_uuid: Task uuid
        :return: API response json
        """
        url = f'{self.ANY_RUN_API_URL}/analysis/stop/{task_uuid}'
        return await self._make_request_async('PATCH', url)

    def delete_task(self, task_uuid: Union[UUID, str]) -> dict:
        """
        Deletes task from the history. The task must belong to the current user

        :param task_uuid: Task uuid
        :return: API response json
        """
        return execute_synchronously(self.delete_task_async, task_uuid)

    async def delete_task_async(self, task_uuid: Union[UUID, str]) -> dict:
        """
        Deletes running task. The task must belong to the current user

        :param task_uuid: Task uuid
        :return: API response json
        """
        url = f'{self.ANY_RUN_API_URL}/analysis/delete/{task_uuid}'
        return await self._make_request_async('DELETE', url)

    def remove_task_from_queue(self, queue_task_id: Union[UUID, str]) -> dict:
        """
        Removes a queued task from the queue. The task must belong to the current user and must not have been started.
        Use the queue task id received from the analysis run method with the **queue_parallel** option.
        The stop_task and delete_task methods do not remove queued tasks.

        :param queue_task_id: Queue task id
        :return: API response json
        :raises RunTimeException: The server answers 404 if there is no such queued task or it belongs to another user,
            409 if the task is already being started, 400 if the id is not valid
        """
        return execute_synchronously(self.remove_task_from_queue_async, queue_task_id)

    async def remove_task_from_queue_async(self, queue_task_id: Union[UUID, str]) -> dict:
        """
        Removes a queued task from the queue. The task must belong to the current user and must not have been started.
        Use the queue task id received from the analysis run method with the **queue_parallel** option.
        The stop_task and delete_task methods do not remove queued tasks.

        :param queue_task_id: Queue task id
        :return: API response json
        :raises RunTimeException: The server answers 404 if there is no such queued task or it belongs to another user,
            409 if the task is already being started, 400 if the id is not valid
        """
        url = f'{self.ANY_RUN_API_URL}/analysis/queue/{queue_task_id}'
        return await self._make_request_async('DELETE', url)

    def get_queued_tasks(self) -> list[dict]:
        """
        Returns the tasks of the current user that are waiting in the queue (see the **queue_parallel** option).
        Each task is a dict with the keys:

        * queueTaskId - queue task id, the same as the analysis run method returned
        * tasksAhead - the number of tasks ahead. An approximate position: the value may lag behind for a few seconds
        * queueLastReason - why the task is still waiting, for example "user-parallels-limit"
        * environments - dict with the environment of the task (os, bitness, version, variant, locale, type, ...)
        * createdAt - when the task was created, ISO 8601 UTC string

        A task appears in the list a few seconds after the analysis run method has returned its queue task id, and
        leaves it when the task starts. To find out if a task has started, use get_task_status.

        :return: The list of queued tasks. It is empty if nothing is waiting in the queue
        """
        return execute_synchronously(self.get_queued_tasks_async)

    async def get_queued_tasks_async(self) -> list[dict]:
        """
        Returns the tasks of the current user that are waiting in the queue (see the **queue_parallel** option).
        Each task is a dict with the keys:

        * queueTaskId - queue task id, the same as the analysis run method returned
        * tasksAhead - the number of tasks ahead. An approximate position: the value may lag behind for a few seconds
        * queueLastReason - why the task is still waiting, for example "user-parallels-limit"
        * environments - dict with the environment of the task (os, bitness, version, variant, locale, type, ...)
        * createdAt - when the task was created, ISO 8601 UTC string

        A task appears in the list a few seconds after the analysis run method has returned its queue task id, and
        leaves it when the task starts. To find out if a task has started, use get_task_status.

        :return: The list of queued tasks. It is empty if nothing is waiting in the queue
        """
        url = f'{self.ANY_RUN_API_URL}/analysis/queue'
        return (await self._make_request_async('GET', url)).get('data', [])

    def get_task_status(self, task_uuid: Union[UUID, str], simplify: bool = True) -> Iterator[dict]:
        """
        Information about the task status is sent to the event stream.
        Returns a synchronous iterator to process the actual status until the task is completed.

        A queue task id (see the **queue_parallel** option) can be used instead of the task uuid. A queued task has the
        QUEUED status. After the task has started, the simplified dict contains its real uuid in the **task_uuid** key.
        Read the stream to the end: the connection of a stream that is abandoned half-way stays open.

        :param task_uuid: Task uuid or queue task id
        :param simplify: If enabled, returns a simplified dict with the remaining scan time, the current task status
            and the task uuid else returns the entire response
        """
        return execute_async_iterator(self.get_task_status_async(task_uuid, simplify))

    async def get_task_status_async(self, task_uuid: Union[UUID, str], simplify: bool = True) -> AsyncIterator[dict]:
        """
        Information about the task status is sent to the event stream.
        Returns an asynchronous iterator to process the actual status until the task is completed.

        A queue task id (see the **queue_parallel** option) can be used instead of the task uuid. A queued task has the
        QUEUED status. After the task has started, the simplified dict contains its real uuid in the **task_uuid** key.
        Read the stream to the end: the connection of a stream that is abandoned half-way stays open.

        :param task_uuid: Task uuid or queue task id
        :param simplify: Returns a simplified dict with the remaining scan time, the current task status and the task uuid
        """
        url = f'{self.ANY_RUN_API_URL}/analysis/monitor/{task_uuid}'

        response = await self._make_request_async('GET', url, parse_response=False, stream=True)
        await self._check_response_content_type(
            response.headers.get('Content-Type') if self._enable_requests else response.content_type,
            response,
        )

        async for chunk in self._iterate_event_stream(response):
            # Skip the end of chunk and any meta information
            # https://developer.mozilla.org/en-US/docs/Web/API/Server-sent_events/Using_server-sent_events#fields
            if chunk.strip() and not chunk.startswith((b'id', b'event', b'entry')):
                yield await self._prepare_response(chunk, simplify, task_uuid)

    def get_user_environment(self) -> dict:
        """
        Request available user's environment

        :return: API response json
        """
        return execute_synchronously(self.get_user_environment_async)

    async def get_user_environment_async(self) -> dict:
        """
        Request available user's environment

        :return: API response json
        """
        url = f'{self.ANY_RUN_API_URL}/environment'
        return await self._make_request_async('GET', url)

    def get_user_limits(self) -> dict:
        """
        Request user's API limits

        :return: API response json
        """
        return execute_synchronously(self.get_user_limits_async)

    async def get_user_limits_async(self) -> dict:
        """
        Request available user's environment

        :return: API response json
        """
        url = f'{self.ANY_RUN_API_URL}/user'
        return (await self._make_request_async('GET', url, scoped=False)).get('data').get('limits')

    def get_user_presets(self) -> list[dict]:
        """
        Request user's presets

        :return: API response json
        """
        return execute_synchronously(self.get_user_presets_async)

    async def get_user_presets_async(self) -> list[dict]:
        """
        Request user's presets

        :return: API response json
        """
        url = f'{self.ANY_RUN_API_URL}/user/presets'
        return await self._make_request_async('GET', url)

    def download_pcap(self, task_uuid: Union[UUID, str], filepath: Optional[str] = None) -> Optional[bytes]:
        """
        Returns a dump of network traffic obtained during the analysis.
        If **filepath** option is specified, dumps traffic to the file instead

        :param task_uuid: Task uuid
        :param filepath: Path to file
        :return: Network traffic bytes
        """
        return execute_synchronously(self.download_pcap_async, task_uuid, filepath)

    async def download_pcap_async(self, task_uuid: Union[UUID, str], filepath: Optional[str] = None) -> Optional[bytes]:
        """
        Returns a dump of network traffic obtained during the analysis.
        If **filepath** option is specified, dumps traffic to the file instead

        :param task_uuid: Task uuid
        :param filepath: Path to file
        :return: Network traffic bytes
        """
        url = f'{self.ANY_RUN_CONTENT_URL}/{task_uuid}/download/pcap'
        return await self._download_sample(url, 'pcap', task_uuid, filepath)

    def get_analysis_verdict(self, task_uuid: Union[UUID, str], use_retry: bool = False) -> str:
        """
        Returns a threat level text. Possible values:

        * No threats detected
        * Suspicious activity
        * Malicious activity

        :param task_uuid: Task uuid
        :return: Threat level text
        """
        verdict = execute_synchronously(self.get_analysis_verdict_async, task_uuid)
        if verdict is None and use_retry:
            time.sleep(Config.DEFAULT_WAITING_TIMEOUT_IN_SECONDS)
            verdict = execute_synchronously(self.get_analysis_verdict_async, task_uuid)

        return verdict

    async def get_analysis_verdict_async(self, task_uuid: Union[UUID, str]) -> Union[str, None]:
        """
        Returns a threat level text. Possible values:

        * No threats detected
        * Suspicious activity
        * Malicious activity

        :param task_uuid: Task uuid
        :return: Threat level text
        """
        report = await self.get_analysis_report_async(task_uuid, report_format='json')
        return report.get('data', {}).get('analysis', {}).get('scores', {}).get('verdict', {}).get('threatLevelText', None)

    def download_file_sample(self, task_uuid: Union[UUID, str], filepath: Optional[str] = None) -> Optional[bytes]:
        """
        Returns a file sample data inside the **zip** archive.
        If **filepath** option is specified, dumps file sample to the zip archive instead.
        The archive password is: infected

        :param task_uuid: Task uuid
        :param filepath: Path to file
        :return: Network traffic bytes
        """
        return execute_synchronously(self.download_file_sample_async, task_uuid, filepath)

    async def download_file_sample_async(self, task_uuid: Union[UUID, str], filepath: Optional[str] = None) -> Optional[bytes]:
        """
        Returns a file sample data inside the **zip** archive.
        If **filepath** option is specified, dumps file sample to the zip archive instead.
        The archive password is: infected

        :param task_uuid: Task uuid
        :param filepath: Path to file
        :return: Network traffic bytes
        """
        report = await self.get_analysis_report_async(task_uuid, report_format='json')
        url = await self._extract_sample_url(report.get('data'))

        return await self._download_sample(url, 'zip', task_uuid, filepath)

    async def _generate_multipart_request_body(
        self,
        file_content: Optional[bytes] = None,
        filename: Optional[str] = None,
        filepath: Optional[str] = None,
        **params,
    ) -> aiohttp.MultipartWriter:
        """
        Generates request body for the **form-data** content type

        :param file_content: File bytes to analyse.
        :param filename: Filename with file extension.
        :param filepath: Absolute path to file. If specified, automatically process file content and filename
        :param params: Dictionary with task settings
        :return: Request payload stored in aiohttp MultipartWriter object instance
        """
        form_data = aiohttp.MultipartWriter('form-data')

        # Prepare file payload
        file_content, filename = await self._get_file_payload(file_content, filename, filepath)

        disposition = f'form-data; name="file"; filename="{filename}"'
        file_content.headers['Content-Disposition'] = disposition
        form_data.append_payload(file_content)

        # Choose a task type
        params = await self._set_task_object_type(params, 'file')

        # Prepare analysis settings payload
        for param, value in drop_empty_values(params).items():
            part = form_data.append(str(value))
            part.set_content_disposition('form-data', name=param)

        return form_data

    async def _generate_request_body(self, object_type: str, **params) -> dict[str, Union[int, str, bool]]:
        """
         Generates request body for the **application/json** content type

        :param object_type: Sandbox object type
        :param params: Dictionary with task settings
        :return: Request payload stored in dictionary
        """
        request_body = drop_empty_values(params)
        return await self._set_task_object_type(request_body, object_type)

    async def _prepare_response(self, chunk: bytes, simplify: bool, task_uuid: str) -> dict:
        """
        Deserialize response bytes to dictionary

        :param chunk: Current content chunk
        :param simplify: Returns a simplified dict with the remaining scan time and the current task status
        :return: API response json
        """
        # Exclude 'data: ' field from the chunk and decode entire dictionary
        status_data = json.loads(chunk[6:].decode())

        if not simplify:
            return status_data

        task = status_data.get('task')

        # Queued, canceled and failed to start tasks are described by a message without the task data
        if not isinstance(task, dict):
            return {
                'status': await self._resolve_message_status(status_data),
                'seconds_remaining': None,
                'task_uuid': None,
                'info': status_data.get('message'),
            }

        real_task_uuid = task.get('uuid')
        return {
            'status': await self._resolve_task_status(task.get('status')),
            'seconds_remaining': task.get('remaining'),
            'task_uuid': real_task_uuid,
            'info': f'For interactive analysis follow: {self.ANY_RUN_APP_URL}/tasks/{real_task_uuid or task_uuid}',
        }

    async def _iterate_event_stream(self, response: Union[requests.Response, aiohttp.ClientResponse]) -> AsyncIterator[bytes]:
        """
        Yields the raw lines of the event stream until it is closed

        :param response: API response
        """
        if self._enable_requests:
            with response:
                for line in response.iter_lines():
                    yield line + b'\n'
        else:
            while True:
                chunk = await response.content.readuntil(b'\n')

                # Stop iteration if event stream is closed
                if not chunk:
                    break
                yield chunk

    async def _read_content_stream(self, response: Union[requests.Response, aiohttp.ClientResponse]) -> Union[bytes, dict, str]:
        """
        Receives the first fragment of the stream and decodes it

        :param response: ClientRepose object
        :return: Decoded content
        """
        if self._enable_requests:
            await self._check_response_content_type(response.headers.get('Content-Type'), response)
        else:
            await self._check_response_content_type(response.content_type, response)

        if isinstance(response, aiohttp.ClientResponse):
            chunk = await response.content.read()
        else:
            chunk = response.content
        return chunk.decode()

    async def _check_response_content_type(
        self,
        content_type: str,
        response: Union[aiohttp.ClientResponse, requests.Response],
    ) -> None:
        """
        Checks if the response has a **stream-like** content-type

        :param response: API response
        :raises RunTimeException: If response has a different content-type
        """
        if not content_type.startswith(('text/event-stream', 'application/octet-stream')):
            status = response.status_code if self._enable_requests else response.status

            if content_type.startswith('application/json'):
                description = response.json() if self._enable_requests else await response.json(content_type=None)
                raise RunTimeException(description.get('message'), status)
            raise RunTimeException('An unspecified error occurred while reading the stream', status)

    async def _prepare_iocs(self, iocs: list[dict], iocs_reputaiton: str) -> list[dict]:
        """
        Filter IOCs collection using specified reputation type.

        :param iocs: The list of the IOCs
        :param iocs_reputaiton: IOCs reputation

        :return: Filtered IOCs collection
        """
        iocs_matching = {'all': [0, 1, 2], 'suspicious': [1, 2], 'malicious': [2]}.get(iocs_reputaiton)

        if not iocs_matching:
            raise RunTimeException('Unspecified IOCs reputation. Supports: all, suspicious, malicious')

        return [ioc for ioc in iocs if ioc.get('reputation') in iocs_matching]

    async def _download_sample(
        self,
        url: str,
        content_type: str,
        task_uuid: Union[UUID, str],
        filepath: Optional[str] = None,
    ) -> Optional[bytes]:
        """
        Reads sample content from the stream

        :param url: Sample download url
        :param task_uuid: Task UUID
        :param filepath: Path to save the sample
        :return: Content bytes if **filepath** option is not specified
        """
        response = await self._make_request_async('GET', url, parse_response=False)
        sample = response.content if self._enable_requests else await response.content.read()

        if filepath:
            await self._dump_response_content(sample, filepath, task_uuid, content_type)
            return None

        return sample

    async def _dump_response_content(
        self,
        content: Union[dict, bytes, str],
        filepath: str,
        task_uuid: str,
        content_type: str,
    ) -> None:
        """
        Saves response_data to the file according to content type and filepath

        :param content: Response data
        :param filepath: File path
        :param task_uuid: Task UUID
        :param content_type: Response data content type. Supports binary, html.
            Any other formats will be recognized as json
        """
        if content_type == 'binary':
            await self._process_dump(f'{os.path.abspath(filepath)}/{task_uuid}_traffic', content, 'wb')
        elif content_type in {'html', 'tier1-html'}:
            await self._process_dump(f'{os.path.abspath(filepath)}/{task_uuid}_report.html', content, 'w')
        elif content_type == 'zip':
            await self._process_dump(f'{os.path.abspath(filepath)}/{task_uuid}_file_sample.zip', content, 'wb')
        elif content_type == 'pcap':
            await self._process_dump(
                f'{os.path.abspath(filepath)}/{task_uuid}_network_traffic_dump.zip',
                content,
                'wb',
            )
        else:
            await self._process_dump(
                f'{os.path.abspath(filepath)}/{task_uuid}_report_{content_type}.json',
                json.dumps(content),
                'w',
            )

    async def _get_file_payload(
        self,
        file_content: Optional[bytes] = None,
        filename: Optional[str] = None,
        filepath: Optional[str] = None,
    ) -> tuple[aiohttp.Payload, str]:
        """
        Generates file payload from received file content. Tries to open a file if given a file path

        :param file_content: File bytes to analyse.
        :param filename: Filename with file extension.
        :param filepath: Absolute path to file. If specified, automatically process file content and filename
        :return: Aiohttp Payload object instance
        :raises RunTimeException: If invalid filepath is received
        """
        if file_content and filename:
            return file_content if self._enable_requests else aiohttp.get_payload(file_content), filename
        if filepath:
            if not os.path.isfile(filepath):
                raise RunTimeException(f'Received not valid filepath: {filepath}')

            async with aiofiles.open(filepath, mode='rb') as file:
                content = await file.read()
                return (
                    content if self._enable_requests else aiohttp.get_payload(content),
                    os.path.basename(filepath),
                )
        else:
            raise RunTimeException('You must specify file_content with filename or filepath to start analysis')

    @staticmethod
    async def _resolve_message_status(status_data: dict) -> str:
        """
        Converts a stream message without task data to a string status representation.
        Supports the queued, canceled and failed to start states
        """
        message = str(status_data.get('message') or '').lower()

        if status_data.get('error'):
            return 'FAILED'
        if 'queue' in message or 'launched soon' in message:
            return 'QUEUED'
        if 'cancel' in message or 'unknown' in message:
            return 'CANCELED'
        return 'UNKNOWN'

    @staticmethod
    async def _resolve_task_status(status_code: int) -> str:
        """Converts an integer status code value to a string representation"""
        if status_code == -1:
            return 'FAILED'
        if 50 <= status_code <= 99:
            return 'RUNNING'
        if status_code == 100:
            return 'COMPLETED'
        return 'PREPARING'

    @staticmethod
    async def _set_task_object_type(params: dict[str, Union[int, str, bool]], obj_type: str) -> dict[str, Union[int, str, bool]]:
        """
        Sets **obj_type** value to 'rerun' if **task_rerun_uuid** parameter is not None.
        Otherwise, sets received object type

        :param params: Dictionary with task settings
        :param obj_type: Sandbox task object type
        :return: Dictionary with task settings
        """
        if params.get('task_rerun_uuid'):
            params['obj_type'] = 'rerun'
        else:
            params['obj_type'] = obj_type
        return params

    @staticmethod
    async def _process_dump(filepath: str, content: Union[dict, bytes, str], mode: str) -> None:
        """
        Saves response_data to the file

        :param filepath: File path
        :param content: Response data content
        :param mode: Way to interact with a file for aiofiles library.
            Similar to the build-in open() function mode
        :return:
        """
        async with aiofiles.open(filepath, mode) as file:
            await file.write(content)

    @staticmethod
    async def _extract_sample_url(report: dict) -> str:
        """
        Returns file sample url

        :param report: Analysis summary
        :return: File sample download url
        :raises RunTimeException: If the file sample is private or analysis summary does not contain a file sample
        """
        if report.get('analysis').get('options').get('privateSample') == 'false':
            raise RunTimeException('The requested analysis contains private content')

        if report.get('analysis').get('content').get('mainObject').get('type') != 'file':
            raise RunTimeException('The requested analysis does not contain a file sample')

        return report.get('analysis').get('content').get('mainObject').get('permanentUrl')
