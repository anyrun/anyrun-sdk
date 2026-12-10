import asyncio
from collections.abc import AsyncIterator, Iterator
from typing import Optional, Union
from uuid import UUID

import aiohttp

from anyrun.connectors.base_connector import AnyRunConnector
from anyrun.utils.config import Config
from anyrun.utils.utility_functions import execute_async_iterator, execute_synchronously


class YaraLookupConnector(AnyRunConnector):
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
    ) -> None:
        """
        :param api_key: ANY.RUN API-KEY without a prefix.
        :param integration: Name of the integration.
        :param trust_env: Trust environment settings for proxy configuration.
        :param verify_ssl: Enable/disable SSL verification option.
        :param proxy: Proxy url. Example: https://<host>:<port>.
        :param proxy_username: Proxy username.
        :param proxy_password: Proxy password.
        :param connector: A custom aiohttp connector.
        :param timeout: Override the session’s timeout.
        :param enable_requests: Use requests.request to make api calls. May block the event loop.
        :param root_url: Root URL for the API.
        :param team_id: Teamspace team identifier. Applied to every request made by the connector.
        :param customer_id: Teamspace customer identifier. Applied to every request made by the connector.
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
        )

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
        url = f'{self.ANY_RUN_API_URL}/intelligence/keycheck'
        await self._make_request_async('GET', url)
        return {'status': 'ok', 'description': 'Successful credential verification'}

    def run_yara_search(self, yara_rule: str) -> str:
        """
         Initializes a new search according to the specified YARA rule
        `
        :param yara_rule: Valid YARA rule
        :return: Search ID
        """
        return execute_synchronously(self.run_yara_search_async, yara_rule)

    async def run_yara_search_async(self, yara_rule: str) -> Union[UUID, str]:
        """
        Initializes a new search according to the specified YARA rule
        `
        :param yara_rule: Valid YARA rule
        :return: Search ID
        """
        url = f'{self.ANY_RUN_API_URL}/intelligence/yara-lookup/search'
        body = {'query': yara_rule}

        response_data = await self._make_request_async('POST', url, json=body)
        return response_data.get('queryId')

    def get_search_status(self, search_uuid: Union[UUID, str], simplify: bool = True) -> Iterator[dict]:
        """
        Returns a synchronous iterator to process the actual status until the task is completed.

        :param search_uuid: Search ID
        :param simplify: Returns a simplified dict with the current search status
        :return: Number of matches
        """
        return execute_async_iterator(self.get_search_status_async(search_uuid, simplify))

    async def get_search_status_async(self, search_uuid: Union[UUID, str], simplify: bool = True) -> AsyncIterator[dict]:
        """
        Returns an asynchronous iterator to process the actual status until the task is completed.

        :param search_uuid: Search ID
        :param simplify: Returns a simplified dict with the current search status
        :return: Number of matches
        """
        url = f'{self.ANY_RUN_API_URL}/intelligence/yara-lookup/search/{search_uuid}/count'

        while True:
            response_data = await self._make_request_async('GET', url)

            if response_data.get('searchInfo').get('status') == 'done':
                yield await self._prepare_response(response_data, simplify)
                break
            else:
                yield await self._prepare_response(response_data, simplify)

            await asyncio.sleep(Config.DEFAULT_WAITING_TIMEOUT_IN_SECONDS)

    def get_search_result(self, search_uuid: Union[UUID, str], simplify: bool = False) -> Optional[list[dict]]:
        """
        Returns a list of YARA search matches

        :param search_uuid: Search ID
        :param simplify: Return None if no threats has been detected
        :return: API response in specified format. Returns an empty list if no matches are found
        """
        return execute_synchronously(self.get_search_result_async, search_uuid, simplify)

    async def get_search_result_async(self, search_uuid: Union[UUID, str], simplify: bool = False) -> Optional[list[dict]]:
        """
        Returns a list of YARA search matches

        :param search_uuid: Search ID
        :param simplify: Return None if no threats has been detected
        :return: API response in specified format. Returns an empty list if no matches are found
        """
        url = f'{self.ANY_RUN_API_URL}/intelligence/yara-lookup/search/{search_uuid}'

        response_data = await self._make_request_async('GET', url)
        matches = response_data.get('matches')

        if simplify and not matches:
            return None
        return matches

    def get_stix_search_result(self, search_uuid: Union[UUID, str], simplify: bool = False) -> Optional[list[dict]]:
        """
        Returns a list of YARA search matches in stix format

        :param search_uuid: Search ID
        :param simplify: Returns None if no threats has been detected
        :return: API response in specified format. Returns an empty list if no matches are found
        """
        return execute_synchronously(self.get_stix_search_result_async, search_uuid, simplify)

    async def get_stix_search_result_async(self, search_uuid: Union[UUID, str], simplify: bool = False) -> Optional[list[dict]]:
        """
        Returns a list of YARA search matches in stix format

        :param search_uuid: Search ID
        :param simplify: Returns None if no threats has been detected
        :return: API response in specified format. Returns an empty list if no matches are found
        """
        url = f'{self.ANY_RUN_API_URL}/intelligence/yara-lookup/search/{search_uuid}/download/stix'

        response_data = await self._make_request_async('GET', url)
        objects = response_data.get('data').get('objects')

        if simplify and not objects:
            return None
        return objects

    def get_yara(self, yara_rule: str, stix: bool = False) -> list[Optional[dict]]:
        """
        Automate YARA search methods management. Returns a complete list of YARA search matches

        :param yara_rule: Valid YARA rule
        :param stix: Enable/disable receiving matches in stix format
        :return: API response in specified format. Returns an empty list if no matches are found
        """
        return execute_synchronously(self.get_yara_async, yara_rule, stix)

    async def get_yara_async(self, yara_rule: str, stix: bool = False) -> list[Optional[dict]]:
        """
        Automate YARA search methods management. Returns a complete list of YARA search matches

        :param yara_rule: Valid YARA rule
        :param stix: Enable/disable receiving matches in stix format
        :return: API response in specified format. Returns an empty list if no matches are found
        """
        search_uuid = await self.run_yara_search_async(yara_rule)

        # Wait for the search to complete
        async for _ in self.get_search_status_async(search_uuid):
            pass

        if stix:
            return await self.get_stix_search_result_async(search_uuid)

        return await self.get_search_result_async(search_uuid)

    async def _prepare_response(self, response: dict, simplify: bool) -> dict:
        """
        Simplifies response structure if **simplify** parameter is specified

        :param response: Response dict
        :param simplify: Returns a simplified dict with the remaining scan time and the current task status
        :return: Response dict
        """
        if simplify:
            return {'status': await self._resolve_task_status(response.get('searchInfo').get('status'))}
        return response

    @staticmethod
    async def _resolve_task_status(status: Optional[str]) -> Optional[str]:
        """Converts status code to the string representation"""
        if status:
            if status == 'new':
                return 'PREPARING'
            if status == 'processing':
                return 'RUNNING'
            if status == 'done':
                return 'COMPLETED'
            return 'FAILED'
