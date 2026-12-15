from typing import Literal, Optional, Union
from uuid import UUID

import aiohttp

from anyrun.connectors.sandbox.base_connector import BaseSandboxConnector
from anyrun.utils.config import Config
from anyrun.utils.utility_functions import check_if_analysis_initialized, execute_synchronously


class WindowsConnector(BaseSandboxConnector):
    """
    Provides ANY.RUN Sandbox endpoints management for Windows VM.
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
            case_id=case_id,
            new_case=new_case,
            view_as_no_case=view_as_no_case,
        )

    def run_file_analysis(
        self,
        file_content: Optional[bytes] = None,
        filename: Optional[str] = None,
        filepath: Optional[str] = None,
        env_version: Literal['7', '10', '11', 'server 2025'] = '10',
        env_bitness: int = 64,
        env_type: Literal['complete', 'development'] = 'complete',
        env_locale: str = 'en-US',
        opt_network_connect: bool = True,
        opt_network_fakenet: bool = False,
        opt_network_tor: bool = False,
        opt_network_geo: str = 'fastest',
        opt_network_mitm: bool = False,
        opt_network_residential_proxy: bool = False,
        opt_network_residential_proxy_geo: str = 'fastest',
        opt_kernel_heavyevasion: bool = False,
        opt_privacy_type: Literal['public', 'bylink', 'owner', 'byteam'] = 'bylink',
        opt_timeout: int = 240,
        opt_automated_interactivity: bool = True,
        opt_auto_delete_after: Literal['day', 'week', '2 weeks', 'month', ''] = '',
        obj_ext_startfolder: Literal['desktop', 'home', 'downloads', 'appdata', 'temp', 'windows', 'root'] = 'temp',
        obj_ext_cmd: Optional[str] = None,
        obj_force_elevation: bool = False,
        auto_confirm_uac: bool = True,
        obj_ext_extension: bool = True,
        user_tags: Optional[str] = None,
        task_rerun_uuid: Optional[str] = None,
        queue_parallel: bool = False,
        *,
        case_id: Optional[str] = None,
        new_case: Optional[bool] = None,
        view_as_no_case: Optional[bool] = None,
    ) -> Union[UUID, str]:
        """
        Initializes a new file analysis according to the specified parameters
        You can find extended documentation `here <https://any.run/api-documentation/#api-Analysis-PostAnalysis>`_
        Options: file_content and filename have higher priority then filepath option

        :param file_content: File bytes to analyse.
        :param filename: Filename with file extension.
        :param filepath: Absolute path to file. If specified, automatically process file content and filename
        :param env_version: Version of OS. Supports: 7, 10, 11, server 2025.
        :param env_bitness: Bitness of Operation System. Supports 32, 64 for Windows. 64 for Windows Server 2025
        :param env_type: Environment preset type. You can select **development** env for OS Windows 10 x64. For all
            other cases, **complete** env is required
        :param env_locale: Operation system's language. Use locale identifier or country name (Ex: "en-US" or "Brazil").
            Case insensitive.
        :param opt_network_connect: Network connection state
        :param opt_network_fakenet: FakeNet feature status
        :param opt_network_tor: TOR using
        :param opt_network_geo: Tor geo location option. Example: US, AU
        :param opt_network_mitm: HTTPS MITM proxy option.
        :param opt_network_residential_proxy: Residential proxy using
        :param opt_network_residential_proxy_geo: Residential proxy geo location option. Example: US, AU
        :param opt_kernel_heavyevasion: Heavy evasion option
        :param opt_privacy_type: Privacy settings. Supports: public, bylink, owner, byteam
        :param opt_timeout: Timeout option. Size range: 10-660
        :param opt_automated_interactivity: Automated Interactivity (ML) option
        :param opt_auto_delete_after: Specify after what period of time this report should be deleted
        :param obj_ext_startfolder: Start object from. Supports: desktop, home, downloads, appdata, temp, windows,
            root
        :param obj_ext_cmd: Optional command line.
        :param obj_force_elevation: Forces the file to execute with elevated privileges and an elevated token
            (for PE32, PE32+, PE64 files only)
        :param auto_confirm_uac: Auto confirm Windows UAC requests.
        :param obj_ext_extension: Change extension to valid
        :param user_tags: Append user tags to new analysis. Only characters a-z, A-Z, 0-9, hyphen (-), and comma (,)
            are allowed. Max tag length: 16 characters. Max unique tags per task: 8.
        :param task_rerun_uuid: Completed task identifier. Re-runs an existent task if uuid is specified. You can re-run
            task with new parameters
        :param queue_parallel: Queue the task if no parallel slot is available instead of failing. If the task is
            queued, the method returns a queue task id: follow it with get_task_status and cancel it with
            remove_task_from_queue.
        :param case_id: Existing TeamSpace case for this analysis.
        :param new_case: Create a new ordinary case for this analysis when True.
        :param view_as_no_case: Place this analysis under "No case" when True.
            All three case options set to None inherit the connector defaults. Any non-None option
            replaces the entire default case selection for this call. Select at most one case option;
            False flags do not select a case, and without an ID or new_case=True the result is "No case".
        :raises TypeError: If a case option has the wrong type.
        :raises ValueError: If case_id is blank or multiple case options are selected.
        :return: Task uuid. If the task was queued (queue_parallel is enabled), returns the queue task id
        """
        return execute_synchronously(
            self.run_file_analysis_async,
            file_content=file_content,
            filename=filename,
            filepath=filepath,
            env_version=env_version,
            env_bitness=env_bitness,
            env_type=env_type,
            env_locale=env_locale,
            opt_network_connect=opt_network_connect,
            opt_network_fakenet=opt_network_fakenet,
            opt_network_tor=opt_network_tor,
            opt_network_geo=opt_network_geo,
            opt_network_mitm=opt_network_mitm,
            opt_network_residential_proxy=opt_network_residential_proxy,
            opt_network_residential_proxy_geo=opt_network_residential_proxy_geo,
            opt_kernel_heavyevasion=opt_kernel_heavyevasion,
            opt_privacy_type=opt_privacy_type,
            opt_timeout=opt_timeout,
            opt_automated_interactivity=opt_automated_interactivity,
            opt_auto_delete_after=opt_auto_delete_after,
            obj_ext_startfolder=obj_ext_startfolder,
            obj_ext_cmd=obj_ext_cmd,
            obj_force_elevation=obj_force_elevation,
            auto_confirm_uac=auto_confirm_uac,
            obj_ext_extension=obj_ext_extension,
            task_rerun_uuid=task_rerun_uuid,
            queue_parallel=queue_parallel,
            case_id=case_id,
            new_case=new_case,
            view_as_no_case=view_as_no_case,
            user_tags=user_tags,
        )

    @check_if_analysis_initialized
    async def run_file_analysis_async(
        self,
        file_content: Optional[bytes] = None,
        filename: Optional[str] = None,
        filepath: Optional[str] = None,
        env_version: Literal['7', '10', '11', 'server 2025'] = '10',
        env_bitness: int = 64,
        env_type: Literal['complete', 'development'] = 'complete',
        env_locale: str = 'en-US',
        opt_network_connect: bool = True,
        opt_network_fakenet: bool = False,
        opt_network_tor: bool = False,
        opt_network_geo: str = 'fastest',
        opt_network_mitm: bool = False,
        opt_network_residential_proxy: bool = False,
        opt_network_residential_proxy_geo: str = 'fastest',
        opt_kernel_heavyevasion: bool = False,
        opt_privacy_type: Literal['public', 'bylink', 'owner', 'byteam'] = 'bylink',
        opt_timeout: int = 240,
        opt_automated_interactivity: bool = True,
        opt_auto_delete_after: Literal['day', 'week', '2 weeks', 'month', ''] = '',
        obj_ext_startfolder: Literal['desktop', 'home', 'downloads', 'appdata', 'temp', 'windows', 'root'] = 'temp',
        obj_ext_cmd: Optional[str] = None,
        obj_force_elevation: bool = False,
        auto_confirm_uac: bool = True,
        obj_ext_extension: bool = True,
        user_tags: Optional[str] = None,
        task_rerun_uuid: Optional[str] = None,
        queue_parallel: bool = False,
        *,
        case_id: Optional[str] = None,
        new_case: Optional[bool] = None,
        view_as_no_case: Optional[bool] = None,
    ) -> Union[UUID, str]:
        """
        Initializes a new file analysis according to the specified parameters
        You can find extended documentation `here <https://any.run/api-documentation/#api-Analysis-PostAnalysis>`_
        Options: file_content and filename have higher priority then filepath option

        :param file_content: File bytes to analyse.
        :param filename: Filename with file extension.
        :param filepath: Absolute path to file. If specified, automatically process file content and filename
        :param env_version: Version of OS. Supports: 7, 10, 11, server 2025.
        :param env_bitness: Bitness of Operation System. Supports 32, 64 for Windows. 64 for Windows Server 2025
        :param env_type: Environment preset type. You can select **development** env for OS Windows 10 x64. For all
            other cases, **complete** env is required
        :param env_locale: Operation system's language. Use locale identifier or country name (Ex: "en-US" or "Brazil").
            Case insensitive.
        :param opt_network_connect: Network connection state
        :param opt_network_fakenet: FakeNet feature status
        :param opt_network_tor: TOR using
        :param opt_network_geo: Tor geo location option. Example: US, AU
        :param opt_network_mitm: HTTPS MITM proxy option.
        :param opt_network_residential_proxy: Residential proxy using
        :param opt_network_residential_proxy_geo: Residential proxy geo location option. Example: US, AU
        :param opt_kernel_heavyevasion: Heavy evasion option
        :param opt_privacy_type: Privacy settings. Supports: public, bylink, owner, byteam
        :param opt_timeout: Timeout option. Size range: 10-660
        :param opt_automated_interactivity: Automated Interactivity (ML) option
        :param opt_auto_delete_after: Specify after what period of time this report should be deleted
        :param obj_ext_startfolder: Start object from. Supports: desktop, home, downloads, appdata, temp, windows,
            root
        :param obj_ext_cmd: Optional command line.
        :param obj_force_elevation: Forces the file to execute with elevated privileges and an elevated token
            (for PE32, PE32+, PE64 files only)
        :param auto_confirm_uac: Auto confirm Windows UAC requests.
        :param obj_ext_extension: Change extension to valid
        :param user_tags: Append user tags to new analysis. Only characters a-z, A-Z, 0-9, hyphen (-), and comma (,)
            are allowed. Max tag length: 16 characters. Max unique tags per task: 8.
        :param task_rerun_uuid: Completed task identifier. Re-runs an existent task if uuid is specified. You can re-run
            task with new parameters
        :param queue_parallel: Queue the task if no parallel slot is available instead of failing. If the task is
            queued, the method returns a queue task id: follow it with get_task_status and cancel it with
            remove_task_from_queue.
        :param case_id: Existing TeamSpace case for this analysis.
        :param new_case: Create a new ordinary case for this analysis when True.
        :param view_as_no_case: Place this analysis under "No case" when True.
            All three case options set to None inherit the connector defaults. Any non-None option
            replaces the entire default case selection for this call. Select at most one case option;
            False flags do not select a case, and without an ID or new_case=True the result is "No case".
        :raises TypeError: If a case option has the wrong type.
        :raises ValueError: If case_id is blank or multiple case options are selected.
        :return: Task uuid. If the task was queued (queue_parallel is enabled), returns the queue task id
        """
        url = f'{self.ANY_RUN_API_URL}/analysis'
        params = {
            **self._resolve_case_parameters(case_id, new_case, view_as_no_case, multipart=True),
            'env_os': 'windows',
            'env_version': env_version,
            'env_bitness': env_bitness,
            'env_type': env_type,
            'env_locale': env_locale,
            'opt_network_connect': opt_network_connect,
            'opt_network_fakenet': opt_network_fakenet,
            'opt_network_tor': opt_network_tor,
            'opt_network_geo': opt_network_geo,
            'opt_network_mitm': opt_network_mitm,
            'opt_network_residential_proxy': opt_network_residential_proxy,
            'opt_network_residential_proxy_geo': opt_network_residential_proxy_geo,
            'opt_kernel_heavyevasion': opt_kernel_heavyevasion,
            'opt_privacy_type': opt_privacy_type,
            'opt_timeout': opt_timeout,
            'opt_automated_interactivity': opt_automated_interactivity,
            'opt_auto_delete_after': opt_auto_delete_after,
            'obj_ext_startfolder': obj_ext_startfolder,
            'obj_ext_cmd': obj_ext_cmd,
            'obj_force_elevation': obj_force_elevation,
            'auto_confirm_uac': auto_confirm_uac,
            'obj_ext_extension': obj_ext_extension,
            'task_rerun_uuid': task_rerun_uuid,
            'queue_parallel': 'true' if queue_parallel else None,
            'user_tags': user_tags,
        }

        if self._enable_requests:
            file_content, filename = await self._get_file_payload(file_content, filename, filepath)
            params = await self._set_task_object_type(params, 'file')
            files = {'file': (filename, file_content)}
            response_data = await self._make_request_async('POST', url, json=params, files=files)
        else:
            body = await self._generate_multipart_request_body(file_content=file_content, filename=filename, filepath=filepath, **params)
            response_data = await self._make_request_async('POST', url, data=body)
        return response_data

    def run_url_analysis(
        self,
        obj_url: str,
        env_version: Literal['7', '10', '11', 'server 2025'] = '10',
        env_bitness: int = 64,
        env_type: Literal['complete', 'development'] = 'complete',
        env_locale: str = 'en-US',
        opt_network_connect: bool = True,
        opt_network_fakenet: bool = False,
        opt_network_tor: bool = False,
        opt_network_geo: str = 'fastest',
        opt_network_mitm: bool = False,
        opt_network_residential_proxy: bool = False,
        opt_network_residential_proxy_geo: str = 'fastest',
        opt_kernel_heavyevasion: bool = False,
        opt_privacy_type: Literal['public', 'bylink', 'owner', 'byteam'] = 'bylink',
        opt_timeout: int = 120,
        opt_automated_interactivity: bool = True,
        opt_auto_delete_after: Literal['day', 'week', '2 weeks', 'month', ''] = '',
        obj_ext_browser: Literal['Microsoft Edge', 'Internet Explorer', 'Google Chrome', 'Mozilla Firefox'] = 'Microsoft Edge',
        obj_ext_extension: bool = True,
        user_tags: Optional[str] = None,
        task_rerun_uuid: Optional[str] = None,
        queue_parallel: bool = False,
        *,
        case_id: Optional[str] = None,
        new_case: Optional[bool] = None,
        view_as_no_case: Optional[bool] = None,
    ) -> Union[UUID, str]:
        """
        Initializes a new analysis according to the specified parameters
        You can find extended documentation `here <https://any.run/api-documentation/#api-Analysis-PostAnalysis>`_

        :param obj_url: Target URL. Size range 5-512. Example: (http/https)://(your-link)
        :param env_version: Version of OS. Supports: 7, 10, 11, server 2025.
        :param env_bitness: Bitness of Operation System. Supports 32, 64 for Windows. 64 for Windows Server 2025
        :param env_type: Environment preset type. You can select **development** env for OS Windows 10 x64. For all
            other cases, **complete** env is required
        :param env_locale: Operation system's language. Use locale identifier or country name (Ex: "en-US" or "Brazil").
            Case insensitive.
        :param opt_network_connect: Network connection state
        :param opt_network_fakenet: FakeNet feature status
        :param opt_network_tor: TOR using
        :param opt_network_geo: Tor geo location option. Example: US, AU
        :param opt_network_mitm: HTTPS MITM proxy option.
        :param opt_network_residential_proxy: Residential proxy using
        :param opt_network_residential_proxy_geo: Residential proxy geo location option. Example: US, AU
        :param opt_kernel_heavyevasion: Heavy evasion option
        :param opt_privacy_type: Privacy settings. Supports: public, bylink, owner, byteam
        :param opt_timeout: Timeout option. Size range: 10-660
        :param opt_automated_interactivity: Automated Interactivity (ML) option
        :param opt_auto_delete_after: Specify after what period of time this report should be deleted
        :param obj_ext_browser: Browser name. Supports: Google Chrome, Mozilla Firefox, Internet Explorer, Microsoft Edge
            for Windows 7, 10, 11. Microsoft Edge for Windows Server 2025.
        :param obj_ext_extension: Change extension to valid
        :param user_tags: Append user tags to new analysis. Only characters a-z, A-Z, 0-9, hyphen (-), and comma (,)
            are allowed. Max tag length: 16 characters. Max unique tags per task: 8.
        :param task_rerun_uuid: Completed task identifier. Re-runs an existent task if uuid is specified. You can re-run
            task with new parameters
        :param queue_parallel: Queue the task if no parallel slot is available instead of failing. If the task is
            queued, the method returns a queue task id: follow it with get_task_status and cancel it with
            remove_task_from_queue.
        :param case_id: Existing TeamSpace case for this analysis.
        :param new_case: Create a new ordinary case for this analysis when True.
        :param view_as_no_case: Place this analysis under "No case" when True.
            All three case options set to None inherit the connector defaults. Any non-None option
            replaces the entire default case selection for this call. Select at most one case option;
            False flags do not select a case, and without an ID or new_case=True the result is "No case".
        :raises TypeError: If a case option has the wrong type.
        :raises ValueError: If case_id is blank or multiple case options are selected.
        :return: Task uuid. If the task was queued (queue_parallel is enabled), returns the queue task id
        """
        return execute_synchronously(
            self.run_url_analysis_async,
            obj_url=obj_url,
            env_version=env_version,
            env_bitness=env_bitness,
            env_type=env_type,
            env_locale=env_locale,
            opt_network_connect=opt_network_connect,
            opt_network_fakenet=opt_network_fakenet,
            opt_network_tor=opt_network_tor,
            opt_network_geo=opt_network_geo,
            opt_network_mitm=opt_network_mitm,
            opt_network_residential_proxy=opt_network_residential_proxy,
            opt_network_residential_proxy_geo=opt_network_residential_proxy_geo,
            opt_kernel_heavyevasion=opt_kernel_heavyevasion,
            opt_privacy_type=opt_privacy_type,
            opt_timeout=opt_timeout,
            opt_automated_interactivity=opt_automated_interactivity,
            opt_auto_delete_after=opt_auto_delete_after,
            task_rerun_uuid=task_rerun_uuid,
            queue_parallel=queue_parallel,
            case_id=case_id,
            new_case=new_case,
            view_as_no_case=view_as_no_case,
            obj_ext_browser=obj_ext_browser,
            obj_ext_extension=obj_ext_extension,
            user_tags=user_tags,
        )

    @check_if_analysis_initialized
    async def run_url_analysis_async(
        self,
        obj_url: str,
        env_version: Literal['7', '10', '11', 'server 2025'] = '10',
        env_bitness: int = 64,
        env_type: Literal['complete', 'development'] = 'complete',
        env_locale: str = 'en-US',
        opt_network_connect: bool = True,
        opt_network_fakenet: bool = False,
        opt_network_tor: bool = False,
        opt_network_geo: str = 'fastest',
        opt_network_mitm: bool = False,
        opt_network_residential_proxy: bool = False,
        opt_network_residential_proxy_geo: str = 'fastest',
        opt_kernel_heavyevasion: bool = False,
        opt_privacy_type: Literal['public', 'bylink', 'owner', 'byteam'] = 'bylink',
        opt_timeout: int = 120,
        opt_automated_interactivity: bool = True,
        opt_auto_delete_after: Literal['day', 'week', '2 weeks', 'month', ''] = '',
        obj_ext_browser: Literal['Microsoft Edge', 'Internet Explorer', 'Google Chrome', 'Mozilla Firefox'] = 'Microsoft Edge',
        obj_ext_extension: bool = True,
        user_tags: Optional[str] = None,
        task_rerun_uuid: Optional[str] = None,
        queue_parallel: bool = False,
        *,
        case_id: Optional[str] = None,
        new_case: Optional[bool] = None,
        view_as_no_case: Optional[bool] = None,
    ) -> Union[UUID, str]:
        """
        Initializes a new analysis according to the specified parameters
        You can find extended documentation `here <https://any.run/api-documentation/#api-Analysis-PostAnalysis>`_

        :param obj_url: Target URL. Size range 5-512. Example: (http/https)://(your-link)
        :param env_version: Version of OS. Supports: 7, 10, 11, server 2025.
        :param env_bitness: Bitness of Operation System. Supports 32, 64 for Windows. 64 for Windows Server 2025
        :param env_type: Environment preset type. You can select **development** env for OS Windows 10 x64. For all
            other cases, **complete** env is required
        :param env_locale: Operation system's language. Use locale identifier or country name (Ex: "en-US" or "Brazil").
            Case insensitive.
        :param opt_network_connect: Network connection state
        :param opt_network_fakenet: FakeNet feature status
        :param opt_network_tor: TOR using
        :param opt_network_geo: Tor geo location option. Example: US, AU
        :param opt_network_mitm: HTTPS MITM proxy option.
        :param opt_network_residential_proxy: Residential proxy using
        :param opt_network_residential_proxy_geo: Residential proxy geo location option. Example: US, AU
        :param opt_kernel_heavyevasion: Heavy evasion option
        :param opt_privacy_type: Privacy settings. Supports: public, bylink, owner, byteam
        :param opt_timeout: Timeout option. Size range: 10-660
        :param opt_automated_interactivity: Automated Interactivity (ML) option
        :param opt_auto_delete_after: Specify after what period of time this report should be deleted
        :param obj_ext_browser: Browser name. Supports: Google Chrome, Mozilla Firefox, Internet Explorer, Microsoft Edge
            for Windows 7, 10, 11. Microsoft Edge for Windows Server 2025.
        :param obj_ext_extension: Change extension to valid
        :param user_tags: Append user tags to new analysis. Only characters a-z, A-Z, 0-9, hyphen (-), and comma (,)
            are allowed. Max tag length: 16 characters. Max unique tags per task: 8.
        :param task_rerun_uuid: Completed task identifier. Re-runs an existent task if uuid is specified. You can re-run
            task with new parameters
        :param queue_parallel: Queue the task if no parallel slot is available instead of failing. If the task is
            queued, the method returns a queue task id: follow it with get_task_status and cancel it with
            remove_task_from_queue.
        :param case_id: Existing TeamSpace case for this analysis.
        :param new_case: Create a new ordinary case for this analysis when True.
        :param view_as_no_case: Place this analysis under "No case" when True.
            All three case options set to None inherit the connector defaults. Any non-None option
            replaces the entire default case selection for this call. Select at most one case option;
            False flags do not select a case, and without an ID or new_case=True the result is "No case".
        :raises TypeError: If a case option has the wrong type.
        :raises ValueError: If case_id is blank or multiple case options are selected.
        :return: Task uuid. If the task was queued (queue_parallel is enabled), returns the queue task id
        """
        url = f'{self.ANY_RUN_API_URL}/analysis'

        body = await self._generate_request_body(
            'url',
            **self._resolve_case_parameters(case_id, new_case, view_as_no_case),
            obj_url=obj_url,
            env_os='windows',
            env_version=env_version,
            env_bitness=env_bitness,
            env_type=env_type,
            env_locale=env_locale,
            opt_network_connect=opt_network_connect,
            opt_network_fakenet=opt_network_fakenet,
            opt_network_tor=opt_network_tor,
            opt_network_geo=opt_network_geo,
            opt_network_mitm=opt_network_mitm,
            opt_network_residential_proxy=opt_network_residential_proxy,
            opt_network_residential_proxy_geo=opt_network_residential_proxy_geo,
            opt_kernel_heavyevasion=opt_kernel_heavyevasion,
            opt_privacy_type=opt_privacy_type,
            opt_timeout=opt_timeout,
            opt_automated_interactivity=opt_automated_interactivity,
            opt_auto_delete_after=opt_auto_delete_after,
            task_rerun_uuid=task_rerun_uuid,
            queue_parallel=True if queue_parallel else None,
            obj_ext_browser=obj_ext_browser,
            obj_ext_extension=obj_ext_extension,
            user_tags=user_tags,
        )
        response_data = await self._make_request_async('POST', url, json=body)
        return response_data

    def run_download_analysis(
        self,
        obj_url: str,
        env_version: Literal['7', '10', '11', 'server 2025'] = '10',
        env_bitness: int = 64,
        env_type: Literal['complete', 'development'] = 'complete',
        env_locale: str = 'en-US',
        opt_network_connect: bool = True,
        opt_network_fakenet: bool = False,
        opt_network_tor: bool = False,
        opt_network_geo: str = 'fastest',
        opt_network_mitm: bool = False,
        opt_network_residential_proxy: bool = False,
        opt_network_residential_proxy_geo: str = 'fastest',
        opt_kernel_heavyevasion: bool = False,
        opt_privacy_type: Literal['public', 'bylink', 'owner', 'byteam'] = 'bylink',
        opt_timeout: int = 240,
        opt_automated_interactivity: bool = True,
        opt_auto_delete_after: Literal['day', 'week', '2 weeks', 'month', ''] = '',
        obj_ext_startfolder: Literal['desktop', 'home', 'downloads', 'appdata', 'temp', 'windows', 'root'] = 'temp',
        obj_ext_cmd: Optional[str] = None,
        obj_ext_useragent: Optional[str] = None,
        obj_ext_extension: bool = True,
        opt_privacy_hidesource: bool = False,
        user_tags: Optional[str] = None,
        task_rerun_uuid: Optional[str] = None,
        queue_parallel: bool = False,
        *,
        case_id: Optional[str] = None,
        new_case: Optional[bool] = None,
        view_as_no_case: Optional[bool] = None,
    ) -> Union[UUID, str]:
        """
        Initializes a new analysis according to the specified parameters
        You can find extended documentation `here <https://any.run/api-documentation/#api-Analysis-PostAnalysis>`_

        :param obj_url: Target URL. Size range 5-512. Example: (http/https)://(your-link)
        :param env_version: Version of OS. Supports: 7, 10, 11, server 2025.
        :param env_bitness: Bitness of Operation System. Supports 32, 64 for Windows. 64 for Windows Server 2025 for Windows.
        :param env_type: Environment preset type. You can select **development** env for OS Windows 10 x64. For all
            other cases, **complete** env is required
        :param env_locale: Operation system's language. Use locale identifier or country name (Ex: "en-US" or "Brazil").
            Case insensitive.
        :param opt_network_connect: Network connection state
        :param opt_network_fakenet: FakeNet feature status
        :param opt_network_tor: TOR using
        :param opt_network_geo: Tor geo location option. Example: US, AU
        :param opt_network_mitm: HTTPS MITM proxy option.
        :param opt_network_residential_proxy: Residential proxy using
        :param opt_network_residential_proxy_geo: Residential proxy geo location option. Example: US, AU
        :param opt_kernel_heavyevasion: Heavy evasion option
        :param opt_privacy_type: Privacy settings. Supports: public, bylink, owner, byteam
        :param opt_timeout: Timeout option. Size range: 10-660
        :param opt_automated_interactivity: Automated Interactivity (ML) option
        :param opt_auto_delete_after: Specify after what period of time this report should be deleted
        :param obj_ext_startfolder: Start object from. Supports: desktop, home, downloads, appdata, temp, windows,
            root
        :param obj_ext_cmd: Optional command line.
        :param obj_ext_useragent: User-Agent value.
        :param obj_ext_extension: Change extension to valid
        :param opt_privacy_hidesource: Option for hiding of source URL.
        :param user_tags: Append user tags to new analysis. Only characters a-z, A-Z, 0-9, hyphen (-), and comma (,)
            are allowed. Max tag length: 16 characters. Max unique tags per task: 8.
        :param task_rerun_uuid: Completed task identifier. Re-runs an existent task if uuid is specified. You can re-run
            task with new parameters
        :param queue_parallel: Queue the task if no parallel slot is available instead of failing. If the task is
            queued, the method returns a queue task id: follow it with get_task_status and cancel it with
            remove_task_from_queue.
        :param case_id: Existing TeamSpace case for this analysis.
        :param new_case: Create a new ordinary case for this analysis when True.
        :param view_as_no_case: Place this analysis under "No case" when True.
            All three case options set to None inherit the connector defaults. Any non-None option
            replaces the entire default case selection for this call. Select at most one case option;
            False flags do not select a case, and without an ID or new_case=True the result is "No case".
        :raises TypeError: If a case option has the wrong type.
        :raises ValueError: If case_id is blank or multiple case options are selected.
        :return: Task uuid. If the task was queued (queue_parallel is enabled), returns the queue task id
        """
        return execute_synchronously(
            self.run_download_analysis_async,
            obj_url=obj_url,
            env_version=env_version,
            env_bitness=env_bitness,
            env_type=env_type,
            env_locale=env_locale,
            opt_network_connect=opt_network_connect,
            opt_network_fakenet=opt_network_fakenet,
            opt_network_tor=opt_network_tor,
            opt_network_geo=opt_network_geo,
            opt_network_mitm=opt_network_mitm,
            opt_network_residential_proxy=opt_network_residential_proxy,
            opt_network_residential_proxy_geo=opt_network_residential_proxy_geo,
            opt_kernel_heavyevasion=opt_kernel_heavyevasion,
            opt_privacy_type=opt_privacy_type,
            opt_timeout=opt_timeout,
            opt_automated_interactivity=opt_automated_interactivity,
            opt_auto_delete_after=opt_auto_delete_after,
            obj_ext_startfolder=obj_ext_startfolder,
            task_rerun_uuid=task_rerun_uuid,
            queue_parallel=queue_parallel,
            case_id=case_id,
            new_case=new_case,
            view_as_no_case=view_as_no_case,
            obj_ext_cmd=obj_ext_cmd,
            obj_ext_useragent=obj_ext_useragent,
            obj_ext_extension=obj_ext_extension,
            opt_privacy_hidesource=opt_privacy_hidesource,
            user_tags=user_tags,
        )

    @check_if_analysis_initialized
    async def run_download_analysis_async(
        self,
        obj_url: str,
        env_version: Literal['7', '10', '11', 'server 2025'] = '10',
        env_bitness: int = 64,
        env_type: Literal['complete', 'development'] = 'complete',
        env_locale: str = 'en-US',
        opt_network_connect: bool = True,
        opt_network_fakenet: bool = False,
        opt_network_tor: bool = False,
        opt_network_geo: str = 'fastest',
        opt_network_mitm: bool = False,
        opt_network_residential_proxy: bool = False,
        opt_network_residential_proxy_geo: str = 'fastest',
        opt_kernel_heavyevasion: bool = False,
        opt_privacy_type: Literal['public', 'bylink', 'owner', 'byteam'] = 'bylink',
        opt_timeout: int = 240,
        opt_automated_interactivity: bool = True,
        opt_auto_delete_after: Literal['day', 'week', '2 weeks', 'month', ''] = '',
        obj_ext_startfolder: Literal['desktop', 'home', 'downloads', 'appdata', 'temp', 'windows', 'root'] = 'temp',
        obj_ext_cmd: Optional[str] = None,
        obj_ext_useragent: Optional[str] = None,
        obj_ext_extension: bool = True,
        opt_privacy_hidesource: bool = False,
        user_tags: Optional[str] = None,
        task_rerun_uuid: Optional[str] = None,
        queue_parallel: bool = False,
        *,
        case_id: Optional[str] = None,
        new_case: Optional[bool] = None,
        view_as_no_case: Optional[bool] = None,
    ) -> Union[UUID, str]:
        """
        Initializes a new analysis according to the specified parameters
        You can find extended documentation `here <https://any.run/api-documentation/#api-Analysis-PostAnalysis>`_

        :param obj_url: Target URL. Size range 5-512. Example: (http/https)://(your-link)
        :param env_version: Version of OS. Supports: 7, 10, 11, server 2025.
        :param env_bitness: Bitness of Operation System. Supports 32, 64 for Windows. 64 for Windows Server 2025
        :param env_type: Environment preset type. You can select **development** env for OS Windows 10 x64. For all
            other cases, **complete** env is required
        :param env_locale: Operation system's language. Use locale identifier or country name (Ex: "en-US" or "Brazil").
            Case insensitive.
        :param opt_network_connect: Network connection state
        :param opt_network_fakenet: FakeNet feature status
        :param opt_network_tor: TOR using
        :param opt_network_geo: Tor geo location option. Example: US, AU
        :param opt_network_mitm: HTTPS MITM proxy option.
        :param opt_network_residential_proxy: Residential proxy using
        :param opt_network_residential_proxy_geo: Residential proxy geo location option. Example: US, AU
        :param opt_kernel_heavyevasion: Heavy evasion option
        :param opt_privacy_type: Privacy settings. Supports: public, bylink, owner, byteam
        :param opt_timeout: Timeout option. Size range: 10-660
        :param opt_automated_interactivity: Automated Interactivity (ML) option
        :param opt_auto_delete_after: Specify after what period of time this report should be deleted
        :param obj_ext_startfolder: Start object from. Supports: desktop, home, downloads, appdata, temp, windows,
            root
        :param obj_ext_cmd: Optional command line.
        :param obj_ext_useragent: User-Agent value.
        :param obj_ext_extension: Change extension to valid
        :param opt_privacy_hidesource: Option for hiding of source URL.
        :param user_tags: Append user tags to new analysis. Only characters a-z, A-Z, 0-9, hyphen (-), and comma (,)
            are allowed. Max tag length: 16 characters. Max unique tags per task: 8.
        :param task_rerun_uuid: Completed task identifier. Re-runs an existent task if uuid is specified. You can re-run
            task with new parameters
        :param queue_parallel: Queue the task if no parallel slot is available instead of failing. If the task is
            queued, the method returns a queue task id: follow it with get_task_status and cancel it with
            remove_task_from_queue.
        :param case_id: Existing TeamSpace case for this analysis.
        :param new_case: Create a new ordinary case for this analysis when True.
        :param view_as_no_case: Place this analysis under "No case" when True.
            All three case options set to None inherit the connector defaults. Any non-None option
            replaces the entire default case selection for this call. Select at most one case option;
            False flags do not select a case, and without an ID or new_case=True the result is "No case".
        :raises TypeError: If a case option has the wrong type.
        :raises ValueError: If case_id is blank or multiple case options are selected.
        :return: Task uuid. If the task was queued (queue_parallel is enabled), returns the queue task id
        """
        url = f'{self.ANY_RUN_API_URL}/analysis'

        body = await self._generate_request_body(
            'download',
            **self._resolve_case_parameters(case_id, new_case, view_as_no_case),
            obj_url=obj_url,
            env_os='windows',
            env_version=env_version,
            env_bitness=env_bitness,
            env_type=env_type,
            env_locale=env_locale,
            opt_network_connect=opt_network_connect,
            opt_network_fakenet=opt_network_fakenet,
            opt_network_tor=opt_network_tor,
            opt_network_geo=opt_network_geo,
            opt_network_mitm=opt_network_mitm,
            opt_network_residential_proxy=opt_network_residential_proxy,
            opt_network_residential_proxy_geo=opt_network_residential_proxy_geo,
            opt_kernel_heavyevasion=opt_kernel_heavyevasion,
            opt_privacy_type=opt_privacy_type,
            opt_timeout=opt_timeout,
            opt_automated_interactivity=opt_automated_interactivity,
            opt_auto_delete_after=opt_auto_delete_after,
            obj_ext_startfolder=obj_ext_startfolder,
            task_rerun_uuid=task_rerun_uuid,
            queue_parallel=True if queue_parallel else None,
            obj_ext_cmd=obj_ext_cmd,
            obj_ext_useragent=obj_ext_useragent,
            obj_ext_extension=obj_ext_extension,
            opt_privacy_hidesource=opt_privacy_hidesource,
            user_tags=user_tags,
        )

        response_data = await self._make_request_async('POST', url, json=body)
        return response_data
