##///////////////////////////////////////////////////////////////////////
##
## (c) University of Southampton IT Innovation Centre, 2021
##
## Copyright in this software belongs to University of Southampton
## IT Innovation Centre of Gamma House, Enterprise Road,
## Chilworth Science Park, Southampton, SO16 7NS, UK.
##
## This software may not be used, sold, licensed, transferred, copied
## or reproduced in whole or in part in any manner or form or in or
## on any media by any person other than in accordance with the terms
## of the Licence Agreement supplied with the software, or otherwise
## without the prior written consent of the copyright owners.
##
## This software is distributed WITHOUT ANY WARRANTY, without even the
## implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
## PURPOSE, except where stated in the Licence Agreement supplied with
## the software.
##
##      Created By :            Panos Melas
##      Created Date :          2021-01-19
##      Created for Project :   ProTego
##
##///////////////////////////////////////////////////////////////////////

from __future__ import annotations

from collections import defaultdict
from typing import Optional, List, Dict
from enum import IntEnum

import time
import json
import re
import logging
import random
import string

import requests

from bs4 import BeautifulSoup
from prettytable import PrettyTable
# from prettytable import TableStyle

from ssmclientlib import ApiClient
from ssmclientlib import Asset
from ssmclientlib import AssetControllerApi
from ssmclientlib import Configuration
from ssmclientlib import DomainModelControllerApi
from ssmclientlib import EntityControllerApi
from ssmclientlib import ModelControllerApi
from ssmclientlib import RelationControllerApi
from ssmclientlib import ThreatControllerApi
from ssmclientlib import AuthzControllerApi
from ssmclientlib.models.import_model_request import ImportModelRequest
from ssmclientlib.models.misbehaviour_set import MisbehaviourSet
from ssmclientlib.models.level import Level
from ssmclientlib.rest import ApiException

from app.core.config2 import settings

from app.models.ssm.twa import TWA
from app.models.ssm.risk import RiskVector
from app.models.ssm.risk import State


# Disable urllib3 debug logging
logging.getLogger("urllib3").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)


class SSMClient():
    """ A client to interact with the SSM service """

    method_decorators: List = []

    def __init__(self, ssm_url: Optional[str] = None,
                 username: Optional[str] = None,
                 password: Optional[str] = None,
                 authenticate: bool = False):
        """
        Initialize the SSMClient.

        Args:
            ssm_url: URL of the SSM host. Defaults to settings.base_ssm_url.
            username: Keycloak username. Defaults to settings.ssm_kc_username.
            password: Keycloak password. Defaults to settings.ssm_kc_password.
            authenticate: if true, initialise a keycloak session on construction.
        """
        self.ssm_host = ssm_url or settings.base_ssm_url
        if not self.ssm_host:
            raise ValueError("ssm_url must be provided or SSM_URL setting must be configured")

        username = username or settings.ssm_kc_username
        password = password or settings.ssm_kc_password

        logger.info("Initialising SSMClient with host: %s", self.ssm_host)

        # initialise session
        self.session = None
        self.session_jcookie = None

        if authenticate:
            if not (username and password):
                raise ValueError("username and password are required when authenticate=True")
            logger.info("Initialising SSMClient with session authentication")
            self.session_jcookie = self.init_session(username, password)
        else:
            logger.info("Initialising SSMClient without session authentication")

        # Create an API client for SSM for a given configuration
        configuration = Configuration(host=self.ssm_host)
        api_client = ApiClient(configuration, cookie=self.session_jcookie)

        # Initialise API Clients
        self.api_model = ModelControllerApi(api_client)
        self.api_asset = AssetControllerApi(api_client)
        self.api_relation = RelationControllerApi(api_client)
        self.api_threat = ThreatControllerApi(api_client)
        self.api_domains = DomainModelControllerApi(api_client)
        self.api_entity = EntityControllerApi(api_client)
        self.api_authz = AuthzControllerApi(api_client)

        logger.debug("API clients successfully initialized for SSM service.")

        # track twa changes
        self.twa_changes = []
        self._TWA_LEVEL_STEM = (
            "http://it-innovation.soton.ac.uk/ontologies/trustworthiness/domain#TrustworthinessLevel"
        )

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close_session()

    def close_session(self):
        if self.session:
            self.session.close()
            self.session = None
            self.session_jcookie = None

    def init_session(self, username: str, password: str) -> str:
        """Initialize a session and log into Keycloak to retrieve the
        JSESSIONID cookie."""

        logger.info("Initializing session and retrieving login page...")

        # 1. Initialize a session
        self.close_session()
        self.session = requests.Session()

        # 2. Get Keycloak login page to obtain necessary cookies
        login_page_url = f'{self.ssm_host}/sso/login'
        login_page_response = self.session.get(login_page_url, timeout=30)
        login_page_response.raise_for_status()

        # 3. Parse the login page HTML
        login_page_soup = BeautifulSoup(login_page_response.text, 'html.parser')

        # 4. Extract form data (e.g., action, input fields) from the login page
        form_data = {
            field.get('name'): field.get('value', '')
            for field in login_page_soup.find_all('input') if field.get('name')
        }

        # 5. Add username and password to form data
        form_data.update({'username': username, 'password': password})

        # 6. Find the correct login URL (check the form's action attribute)
        login_form = login_page_soup.find('form')
        if not login_form or not login_form.get('action'):
            raise ValueError("Unable to find login form action URL")

        login_url = login_form['action']
        if not login_url.startswith(('http://', 'https://')):
            login_url = f'{self.ssm_host}{login_url}'  # Handle relative URLs

        # Step 7: Perform the login request
        login_response = self.session.post(login_url, data=form_data)
        login_response.raise_for_status()  # Ensure the login was successful

        if "Invalid username or password" in login_response.text:
            raise ValueError("Login failed: invalid credentials")

        # Step 8: Extract and return the JSESSIONID cookie
        jsessionid_cookie = self.session.cookies.get('JSESSIONID')
        if not jsessionid_cookie:
            raise ValueError("JSESSIONID cookie not found after login")

        return f'JSESSIONID={jsessionid_cookie}'

    def get_model_controls(self, model_id):
        assets = self.get_assets(model_id)
        assets_dict = {}
        for asset in assets:
            assets_dict[asset.uri[60:]] = asset
        control_sets = self.get_system_controlsets(model_id)
        active_controls = []
        for cs in control_sets.items():
            if cs[1].proposed:
                asset = assets_dict[cs[1].located_at]
                active_controls.append([asset.label, cs[1].control[7:], asset.type[67:]])
        return active_controls

    def get_model_asserted_relations(self, model_id):
        assets = self.get_assets(model_id)
        assets_dict = {}
        for asset in assets:
            assets_dict[asset.uri[60:]] = asset

        relations = self.get_model_relations(model_id)
        asserted_relations = []
        for relation in relations:
            if relation.asserted:
                from_asset = assets_dict[relation.var_from[60:]]
                to_asset = assets_dict[relation.to[60:]]
                asserted_relations.append([from_asset.label, relation.label, to_asset.label])
        return asserted_relations

    # TODO not fully tested
    def import_model(self, model_file_name=None):
        logger.info("importing model...")
        with open(model_file_name, 'rb') as f:
            files = {"file": f}
            imr = ImportModelRequest(file=files)
            self.api_model.import_model(asserted=False, overwrite=False, import_model_request=imr)

    def get_model_webkey(self, model_name: str) -> str:

        if self.session_jcookie is None:
            raise ValueError("Session authentication is required")

        models = self.api_model.list_models()

        model_id = next(
                (model["id"] for model in models if model["name"] == model_name),
                None,
                )

        if model_id is None:
            raise ValueError(f'Model "{model_name}" not found')

        logger.info('"%s" has been identified', model_name)

        authz = self.api_authz.get_authz(model_id)
        model_webkey = authz.write_url
        return model_webkey

    def copy_model(self, model_id, model_name=None):
        if not model_name:
            suffix = ''.join(random.choices(string.ascii_lowercase, k=5))
            model_name = f"copy_{suffix}"
            logger.debug("created model copy name: %s", model_name)

        desc = f"model copy of {model_name}"
        model_dto = {'name': model_name, 'description': desc}
        logger.info("creating model copy %s...", model_name)
        copy_dto = self.api_model.copy_model(model_id, model_dto)
        if not copy_dto:
            models = self.api_model.list_models()
            for model in models:
                if model['name'] == model_name:
                    logger.debug("model copy \"%s\" has been identified", model_name)
                    authz = self.api_authz.get_authz(model['id'])
                    copy_model_webkey = authz.write_url
                    return copy_model_webkey
        return None

    def delete_model_by_name(self, model_name):
        logger.info("deleting model %s", model_name)
        models = self.api_model.list_models()

        for model in models:
            authz = self.api_authz.get_authz(model['id'])
            if model['name'] == model_name:
                web_key = authz.write_url
                res = self.api_model.delete_model(web_key)
                return res
        return None

    def delete_model(self, model_id):
        return self.api_model.delete_model(model_id)

    def get_system_twas(self, model_id):
        return self.api_entity.get_entity_system_twas(model_id)

    def get_domain_twas(self, model_id):
        return self.api_entity.get_entity_domain_twas(model_id)

    def get_control(self, model_id, cs_uri):
        return self.api_entity.get_entity_domain_control(model_id, cs_uri)

    def get_system_csgs(self, model_id):
        return self.api_entity.get_entity_system_control_strategies(model_id)

    def get_system_controlsets(self, model_id):
        return self.api_entity.get_entity_system_control_sets(model_id)

    def get_system_misbehavioursets(self, model_id):
        return self.api_entity.get_entity_system_misbehaviour_sets(model_id)

    def get_domain_misbehaviours(self, model_id):
        return self.api_entity.get_entity_domain_misbehaviours(model_id)

    def get_palette(self, model_id):
        return self.api_model.get_palette(model_id)

    def update_controls(self, model_id, update_controls_request):
        return self.api_asset.update_controls(model_id, update_controls_request)

    def get_model(self, model_id: str):
        """ wrapper method to get_model """
        return self.api_model.get_model(model_id)

    def get_model_info(self, model_id: str):
        """ wrapper method to get_model_info """
        return self.api_model.get_model_info(model_id)

    def update_control_for_asset(self, model_id, asset_id, cs):
        """ wrapper method to update control for asset """
        return self.api_asset.update_control_for_asset(model_id, asset_id, cs)

    def update_misbehaviour_impact(self, model_id, ms: MisbehaviourSet):
        """ wrapper method to update impact for a misbehaviour set """
        return self.api_threat.update_misbehaviour_impact(model_id, ms.id, ms)

    def get_threats(self, model_id):
        """ wrapper method to get model threats """
        cached = "true"  # attempt to use cached threats, if available
        logger.debug("Calling get_threats: cached = %s", cached)
        # return self.api_threat.get_threats(model_id, cached=cached)
        return self.api_threat.get_threats(model_id)

    def get_control_sets(self, model_id):
        """ wrapper method to get model control sets """
        logger.debug("Calling get_control_sets")
        return self.api_threat.get_control_sets(model_id)

    def get_assets(self, model_id):
        """ wrapper method to get model assets """
        return self.api_asset.get_assets(model_id)

    def get_asset_id(self, asset_name, model_id) -> str:
        assets = self.get_assets(model_id)
        for asset in assets:
            if asset.label == asset_name:
                return asset.id
        return None

    def _get_asset_metadata(self, model_id, asset_id):
        """ wrapper method to get asset metadata """
        return self.api_asset.get_asset_metadata(model_id, asset_id)

    def create_asset(self, asset_msg, model_id):
        # logger.debug(f"creating asset: {asset_msg['label']}")
        ret = None
        try:
            resp = self.api_asset.add_asset_to_model(model_id, asset_msg)
            ret = resp.asset
        except ApiException as ex:
            logger.error("failed to add asset %s", ex)
        return ret

    def checkout_model(self, model_id):
        try:
            status = self.api_model.checkout_model(model_id)
            logger.debug("checkout model: %s, %s", type(status), status)
        except ApiException as ex:
            logger.error("failed to get domain models %s", ex)
        else:
            return status

    def checkin_model(self, model_id):
        try:
            status = self.api_model.checkin_model(model_id)
            logger.debug("checkin model: %s, %s", type(status), status)
        except ApiException as ex:
            logger.error("failed to get domain models %s", ex)
        else:
            return status

    def get_domains(self):
        try:
            domains = self.api_domains.get_domain_models()
            logger.debug("got domains: %s, %s", type(domains), domains)
        except ApiException as ex:
            logger.error("failed to get domain models %s", ex)
        return domains

    def create_model(self, model_name):
        try:
            logger.debug("create new SSM model %s", model_name)
        except ApiException as ex:
            logger.error("failed to create new model %s", ex)

    def create_relation(self, link_msg, model_id):
        # logger.debug(f"creating relation: from {link_msg['from']} -> {link_msg['to']}")
        try:
            resp = self.api_relation.create_relation(model_id, link_msg)
            logger.debug(f"CREATE LINK RESPONSE: {type(resp)}, {resp}")
        except ApiException as ex:
            logger.error("failed to add relation %s", ex)

    def get_model_relations(self, model_id: str):
        logger.debug("get model relations")
        relations = []
        try:
            relations = self.api_relation.list_model_relations(model_id)
        except ApiException as ex:
            logger.error("failed to get assets %s", ex)
        return relations

    def get_model_assets(self, model_id: str):
        logger.debug("get model assets")
        assets = []
        try:
            assets = self.api_asset.get_assets(model_id)
        except ApiException as ex:
            logger.error(f"failed to get assets {ex}")
        return assets

    def check_model_exists(self, model_id: str = None):

        logger.debug("check model exists")
        try:
            model = self.api_model.get_model(model_id)
            assert model is not None
            logger.debug("passed check model found OK")

            return True
        except ApiException as e:
            logger.error(f"Exception when checking model: {e}\n")
            return False

    def validate_model(self, model_id: str = None, mode: bool = False):

        logger.info("validating model")
        try:
            # Check whether the model is validated.
            model = self.api_model.get_model(model_id)
            assert model is not None

            # If not, run model validation.
            if (not model.valid) or mode:
                if not model.valid:
                    logger.info("Model is not validated. Validating...")
                else:
                    logger.info("Validating model...")
                self.api_model.validate_model(model_id)
                # logger.debug(f'Validating model...')
                while self.api_model.get_validation_progress(model_id).progress < 1:
                    time.sleep(settings.polling_delay_1)
                    logger.info(".")
                logger.info("Completed model validation")
            else:
                logger.info("model is already validated")
            return True
        except ApiException as e:
            logger.error(f"Exception when validating model: {e}\n")
            return False

    def check_ssm(self):
        logger.debug("check ssm endpoint")
        try:
            # Check whether the model exists which will throw an exception 404
            self.api_model.get_model("xxxxx")
        except ApiException as ex:
            assert ex.status == 404
            ex_dict = json.loads(ex.body)
            assert ex_dict['message'] == "Invalid model"
            return True
        except AssertionError:
            return False

        return True

    def get_full_model(self, model_id: str = None):

        logger.debug("Get full model and validate")
        model = None
        try:
            # Check whether the model exists
            model = self.api_model.get_model(model_id)
            assert model is not None

            # Get information for a model given its id.
            if model.loading_id:
                logger.debug(f"model is loading... {model.loading_id}")
                progress = 0.0
                while True:
                    model_progress = self.api_model.get_loading_progress(model_id, model.loading_id)
                    progress = model_progress.progress
                    # logger.debug(f"...progress {progress*100}%")
                    if progress == 1.0:
                        break
                    time.sleep(settings.polling_delay_2)

                model = model_progress.model
                logger.info(f"model_progress message: {model_progress.message}")
                logger.info(f"model_progress status: {model_progress.status}")
                logger.info(f"model_progress error: {model_progress.error}")
                if model.risk:
                    logger.info(f"model risk {model.risk.label}")
                else:
                    logger.info("model risk might be void")

            logger.info("model is loaded")
            if model.valid:
                logger.info("The model has been already validated successfully.")
            else:
                logger.warning('The model is not valid.')
                return

        except ApiException as e:
            logger.error(f"Exception when calling init_model: {e}\n")
            raise Exception("failed to get full model")

        return model

    def get_model_risks(self, model_id: str = None):
        logger.debug("Get model risks")
        model = None
        try:
            # Get model and risks
            model = self.api_model.get_model_and_risks(model_id)
            assert model is not None

            # logger.info("model is loaded")
            if not model.valid:
                logger.warning('The model is not valid.')
                return

        except ApiException as e:
            logger.error(f"Exception when calling init_model: {e}\n")
            raise Exception("failed to get model risks")

        return model

    def calculate_risk_state(self, model_webkey) -> State:
        logger.debug("Auxiliary method to calculate model risk")

        # build assets dict on short uri as key
        assets = self.get_assets(model_webkey)

        assets_dict = {}
        for asset in assets:
            assets_dict[asset.uri[60:]] = asset

        # calculate risk and consequences
        model = self.calculate_runtime_risk_fast(model_webkey)
        risk_vector = self.extract_risk_vector(model)
        full_risk = self.calculate_runtime_risk_vector_full_from_model(model, risk_vector)

        # add asset info for each consequence
        consequences = full_risk.get("consequences", [])
        for consequence in consequences:
            asset_ref = consequence.get("asset")
            resolved_asset = assets_dict.get(asset_ref)
            consequence["asset"] = {
                    "uri": resolved_asset.uri,
                    "label": resolved_asset.label,
                    "type": resolved_asset.type,
                    "identifier": resolved_asset.id
                    }

        # populate full State object
        risk_state = State(**full_risk)
        logger.debug("calculated model risk state: %s" % risk_vector)

        return risk_state

    def calculate_runtime_risk_fast(self, model_id: str = None, mode: str = "CURRENT", save: bool = False):
        ''' Calculate run-time risks and return new risk '''

        p1 = time.perf_counter()

        try:
            logger.info(f"calculating runtime risk using mode:{mode}, save:{save}")
            model = self.api_model.calculate_risks_blocking(model_id, mode=mode, save=save)
            assert model is not None

            if model.model.risk:
                logger.info(f"risk level for {mode} mode is {model.model.risk} (fast)")
        except ApiException as e:
            logger.error(f"Exception when calling calculate risk fast: {e}\n")
            raise e

        p2 = time.perf_counter()
        logger.debug(f"calculate runtime risk fast time: {p2 - p1} sec")

        return model

    def extract_risk_vector(self, model):
        """ extract risk vector from risk response """

        rv = RiskVector()
        rv_dict = defaultdict(int)

        p1 = time.perf_counter()
        for misb in model.misbehaviour_sets.values():
            if misb.risk:
                rv_dict[misb.risk] += 1

        if rv_dict:
            for level, value in rv_dict.items():
                snake_case = model.levels['riLevels'][level].label.replace(" ", "_").lower()
                # snake_case = self._camel_to_snake(level[16:])
                if hasattr(rv, snake_case):
                    setattr(rv, snake_case, value)
                else:
                    logger.warning(f"unexpected risk level {snake_case}")

        p2 = time.perf_counter()

        logger.debug(f"Extracted risk vector: {rv} in {round((p2 - p1), 4)} sec")

        return rv

    def _camel_to_snake(self, name):
        name = re.sub('(.)([A-Z][a-z]+)', r'\1_\2', name)
        return re.sub('([a-z0-9])([A-Z])', r'\1_\2', name).lower()

    def complexity_to_trustworthness(self, access_complexity):
        stem = "http://it-innovation.soton.ac.uk/ontologies/" \
                "trustworthiness/domain#TrustworthinessLevel"

        if access_complexity == 'L':
            label = 'Low'
        elif access_complexity == 'M':
            label = 'Medium'
        elif access_complexity == 'H':
            label = 'High'
        else:
            logger.error(f"Complexity {access_complexity} is NOT supported")
            return None, None

        return label, f"{stem}{label}"

    def get_level(self, uri):
        if uri == "http://it-innovation.soton.ac.uk/ontologies/trustworthiness/domain#RiskLevelVeryLow":
            return 0
        elif uri == "http://it-innovation.soton.ac.uk/ontologies/trustworthiness/domain#RiskLevelLow":
            return 1
        elif uri == "http://it-innovation.soton.ac.uk/ontologies/trustworthiness/domain#RiskLevelMedium":
            return 2
        elif uri == "http://it-innovation.soton.ac.uk/ontologies/trustworthiness/domain#RiskLevelHigh":
            return 3
        elif uri == "http://it-innovation.soton.ac.uk/ontologies/trustworthiness/domain#RiskLevelVeryHigh":
            return 4

    def calculate_runtime_risk_only(self, model_id: str = None, mode: str = "CURRENT"):
        ''' Calculate run-time risks, no risk return '''

        p1 = time.perf_counter()

        self.api_model.calculate_risks(model_id, mode)
        while self.api_model.get_risk_calc_progress(model_id).progress < 1:
            time.sleep(2)
        p2 = time.perf_counter()

        logger.debug(f"calculate runtime risk times: {p2 - p1} sec")

        return

    def fetch_runtime_risk_vector(self, model_id: str = None) -> RiskVector:
        ''' Fetch run-time risk,
            note: if there is no initial risk calculation the call will fail
            after a limited number (3) of trials
        '''

        p1 = time.perf_counter()

        retries = 3
        for i in range(1, retries + 1):
            try:
                # get the new risk
                logger.debug(f"fetching ssm riskvector ({i}/{retries})")
                ssm_risk_vector = self.api_model.get_model_risk_vector(model_id)
            except Exception as e:
                logger.error(f"Exception when calling ssm riskvector: {e}\n")
                logger.warning(f"retrying {i / retries} failed get ssm riskvector")
                if i == retries:
                    logger.error(f"reached max number of retries {i}/{retries} to get riskvector")
                    raise Exception(f"failed task to get model riskvector: {e}\n")
                time.sleep(i)
                continue
            logger.debug(f"riskvector fetched after {i}/{retries} attempts")
            break

        p2 = time.perf_counter()

        adaptor_risk_vector = RiskVector().dict()
        for item in ssm_risk_vector:
            snake_case_risk_level = ssm_risk_vector[item].level.label.replace(" ", "_").lower()
            adaptor_risk_vector[snake_case_risk_level] = int(ssm_risk_vector[item].count)

        logger.debug(f"MODEL RISK VECTOR: {adaptor_risk_vector}")
        f_time = p2 - p1
        logger.debug(f"\tfetch risk vector timing: {f_time:.3f} sec")

        rv = RiskVector(**adaptor_risk_vector)
        logger.debug(f"RISK VECTOR obj: {rv}")
        return rv

    def calculate_runtime_risk_vector(self, model_id: str = None, mode: str = "CURRENT") -> RiskVector:
        ''' Calculate run-time risks and return new risk '''

        p1 = time.perf_counter()

        # start risk calculation
        self.api_model.calculate_risks(model_id, mode)
        while self.api_model.get_risk_calc_progress(model_id).progress < 1:
            time.sleep(1)
        p2 = time.perf_counter()

        # fetch risk vector
        rv = self.fetch_runtime_risk_vector(model_id)

        p3 = time.perf_counter()

        logger.debug(f"calculate runtime risk times: {p2 - p1}/{p3 - p1} sec")

        logger.info(f"MODEL RISK VECTOR ({mode}): {rv}")
        r_time = p2 - p1
        f_time = p3 - p2
        logger.debug(f"\trisk calculation timings risk: {r_time:.3f} sec, fetch risk vector: {f_time:.3f} sec")

        return rv

    def calculate_runtime_risk_vector_full_fast(self, model_id: str = None, mode: str = "CURRENT",
                                                max_risks: int = 10, fullRisksData=True):
        ''' Calculate run-time risks and return new risk '''

        p1 = time.perf_counter()

        fmodel = self.calculate_runtime_risk_fast(model_id, mode, False)

        p2 = time.perf_counter()
        r_time = p2 - p1
        # logger.debug('Run-time risk calculations have been finished successfully.')
        logger.debug(f"\tfast risk calculation timing, risk: {r_time:.3f} sec")

        state = self.calculate_runtime_risk_vector_full_from_model(fmodel)
        return state

    def calculate_runtime_risk_vector_full_from_model(self, fmodel, risk_vector=None):
        state = {'risk': {}, 'consequences': []}

        p2 = time.perf_counter()

        if risk_vector:
            rv = risk_vector
        else:
            rv = self.extract_risk_vector(fmodel)

        state['risk']['components'] = rv.dict()

        if fmodel.model.risk:
            state['risk']['overall'] = fmodel.levels['riLevels'][fmodel.model.risk].label
        else:
            logger.info("model risk is not found, calculating overall risk through risk vector")
            if rv.overall_level():
                state['risk']['overall'] = rv.overall_level
                logger.info(f"calculated overall risk now is: {state['risk']['overall']}")
            else:
                logger.error(f"Error calculating risk, consider re-run ssm risk calculation {state}")

        misbehaviour_sets = list(fmodel.misbehaviour_sets.values())

        def sortFunc(misb):
            risk_level_value = 0
            if misb.risk:
                risk_level_value = fmodel.levels['riLevels'][misb.risk].level_value
            return risk_level_value

        # sort misbehaviours by current sort function
        # TODO filter our misk.risk null
        misbehaviour_sets.sort(key=sortFunc, reverse=True)

        p3 = time.perf_counter()
        # r_time = p2 - p1
        f_time = p3 - p2

        for misb in misbehaviour_sets:
            # filter MS risk level >= Medium
            if fmodel.levels['riLevels'][misb.risk].level_value < 2:
                break

            # Create risk object
            misb = {
                    "uri": misb.uri,
                    "label": fmodel.misbehaviours[misb.misbehaviour].label,
                    "likelihood": fmodel.levels['liLevels'][misb.likelihood].label,
                    "impact": fmodel.levels['imLevels'][misb.impact_level].label,
                    "description": fmodel.misbehaviours[misb.misbehaviour].description,
                    "risk": fmodel.levels['riLevels'][misb.risk].label,
                    "asset": misb.located_at
            }

            # misb['asset']["additional_properties"] = []

            state['consequences'].append(misb)

        p4 = time.perf_counter()
        # logger.info(f"\tfast risk calculation timing, risk: {r_time:.3f} sec, "
        #             f"fetch risk components: {f_time:.3f} sec")
        logger.debug(f"\tfast risk calculation timing, fetch risk components: {f_time:.3f} sec")
        # logger.info(f"\t\tparsing assets: {(p4-p3):.3f} sec, overall: {(p4-p1):.3f} sec")
        logger.debug(f"\t\tparsing assets: {(p4 - p3):.3f} sec")

        return state

    def get_model_misbehaviour_sets(self, model, include_invisible_misb=False):
        logger.info(f"Getting model misbehaviours (include_invisible_misb = {include_invisible_misb})")
        all_misbehaviour_sets = list(model.misbehaviour_sets.values())
        logger.debug(f"Total misbehaviours: {len(all_misbehaviour_sets)}")
        if include_invisible_misb:
            return all_misbehaviour_sets
        else:
            # Select (filter) only visible misbehaviours
            visible_misbehaviour_sets = [misb for misb in all_misbehaviour_sets if misb.visible]
            logger.info(f"Visible misbehaviours: {len(visible_misbehaviour_sets)}")
            return visible_misbehaviour_sets

    def sort_misbehaviour_sets(self, misbehaviour_sets):
        # sort function to sort by risk value
        def sortFunc(misb):
            risk_level = int(misb.risk_level.value)
            # logger.debug(f"{risk_level}")
            return risk_level

        # sort misbehaviours by current sort function
        misbehaviour_sets.sort(key=sortFunc, reverse=True)
        # logger.debug(f"Sorted misbehaviour sets: {misbehaviour_sets}")
        return misbehaviour_sets

    # Create map of asset uri -> asset
    def get_model_assets_map(self, model):
        assets_map = {}
        for asset in model.assets:
            assets_map[asset.uri] = asset
        return assets_map

    def get_asset_identifier(self, asset_id, model_id: str = None):
        """ find asset additional properties """

        identifier = []
        metadata = self.api_asset.get_metadata_on_asset(model_id, asset_id, async_req=False)
        if metadata:
            for entry in metadata:
                identifier.append({"key": entry.key, "value": entry.value})
                # logger.debug(f"asset identifier key:{entry.key}, value:{entry.value}")
        # else:
        #    logger.debug(f"No metadata found for asset {asset_id}")

        return identifier

    def get_asset_metadata(self, asset_id: str, model_id: str = None):
        """ get asset additional properties """

        logger.debug("get_asset_metadata")

        try:
            # logger.debug(f"calling get metadata on asset model id: {model_id}")
            logger.debug(f"calling get metadata on asset id: {asset_id}")
            metadata = self.api_asset.get_metadata_on_asset(model_id, asset_id, async_req=False)
        except ApiException as ex:
            logger.error(f"get_metadata_on_asset: {ex}")

        if metadata:
            logger.info(f"ASSET METADATA: {metadata}")
        else:
            logger.info(f"No metadata found for asset {asset_id}")
        return metadata

    def get_asset_twas(self, asset_id, model_id: str = None):
        """ get all asset TWAs """

        # twas = self.api_asset.get_asset_twas(model_id, asset_id, async_req=False)
        twas = self.api_asset.get_asset_twas(model_id, asset_id)

        if twas:
            logger.debug(f"Returning {len(twas)} TWAs for asset {asset_id}")
        else:
            logger.debug(f"No TWAs found for asset {asset_id}")
        return twas

    def get_asset_control_sets(self, asset_id, model_id: str = None):
        """ get all asset control sets """

        control_sets = self.api_asset.get_asset_control_sets(model_id, asset_id, async_req=False)

        if control_sets:
            logger.debug(f"Returning {len(control_sets)} control sets")
        else:
            logger.debug(f"No control sets found for asset {asset_id}")
        return control_sets

    def update_asset_twa(self, model_id, asset_id, twa_uri, tw_level, existing_twa=None, track=False):
        """Update the Trustworthiness Assessment (TWA) of a given asset."""

        TW_BASE_URI = "http://it-innovation.soton.ac.uk/ontologies/trustworthiness/domain#TrustworthinessLevel"

        # validate TW level
        try:
            TWALevel[tw_level.upper()]
        except KeyError:
            logger.error(f"Invalid TWALevel provided: {tw_level}")
            return False

        # build payload
        twa_payload = {
            "uri": twa_uri,
            "assertedTWLevel": {"uri": f"{TW_BASE_URI}{tw_level}"}
        }

        # track changes if requested
        if track and existing_twa:
            self._track_twa_change(model_id, asset_id, twa_uri, existing_twa)
            logger.warning("TWA changes are tracked but not saved")

        # perform update
        try:
            logger.debug(f"DRY RUN update_twas_for_asset {twa_payload}")
            result = self.api_asset.update_twas_for_asset(model_id, asset_id, twa_payload)
            return result == "completed"
        except Exception as e:
            logger.error(
                f"Failed to update TWA for asset {asset_id} in model {model_id} with level {tw_level}: {e}"
            )
            return False

    def _track_twa_change(self, model_id, asset_id, twa_uri, existing_twa):
        """Record changes made to a TWA for tracking purposes."""
        logger.debug("Tracking TWA changes")
        self.twa_changes.append({
            "model_id": model_id,
            "cause": "not given",
            "asset_id": asset_id,
            "asset_label": "Unknown label",
            "twa_key": twa_uri,
            "asserted_level_uri": existing_twa.asserted_tw_level.uri,
            "asserted_level_label": existing_twa.asserted_tw_level.label,
            "changed_from": existing_twa.asserted_tw_level.uri,
            "changed_to": twa_uri,
        })

    def get_ssm_asset(self, model_id: str, **identifiers) -> str:
        """
        Gets a unique set of identifiers and returns the corresponding asset in
        the system model. The asset should be determined by a permanent, unique
        and unambiguous set of identifiers. Identifiers could include IP
        address, port numbers, asset_id in OpenVAS report (references). The type
        of asset can be another identifier. The identifiers are inserted into
        the SSM model as meta-data (<key, value> pairs). We thus don't need
        impure names, as the information can be stored and accessed directly
        from the meta-data of the asset. If an identifier in SIEM changes (e.g.,
        IP), then an update should be send to the SSM model. Binding: making
        references usable for access to resources.

        :param model_id: (string) The ID of the respective system model in SSM the
        asset should be located in.
        :param identifiers: (JSON) A list of identifiers to uniquely identify an
        asset in SSM
        :return: The asset as defined in SSM.
        """
        # TODO include selectors which can be applied directly on assets'
        #  attributes, e.g., type, name etc.
        # TODO check if the hostname identifier is stored in the metadata.
        #  If yes then Kubernetes has been configured. If not, the a legacy system
        #  might be in place, check for assets given their ip/port.
        if identifiers is None:
            return None

        if len(identifiers) == 0:
            return None

        meta_pairs = []
        for key, value in identifiers.items():
            meta_pairs.append(f'"key": "{key}", "value": "{value}"')
        metajson_string = f'[{{{",".join(meta_pairs)}}}]'
        logger.debug(f"Calling get_assets_by_metadata for model {model_id}, query: {metajson_string}")
        return self.api_asset.get_assets_by_metadata(model_id, metajson_string)

    def get_ssm_assets_by_metadata(self, model_id: str, meta_pairs: List[Dict[str, str]]) -> List[Asset]:
        """
        Get assets by additional properties i.e. metadata

        Args:
            model_id: The model identifier
            meta_pairs: A list of {"key": ..., "value": ...} dicts,
                        e.g. [{"key": "host", "value": "ML"}, {"key": "port", "value": "80"}]
        Returns:
            A list of asset objects from the API
        """

        # TODO merge or replace get_ssm_asset method

        # encoded_meta_pairs = [ {k: quote(v) for k, v in item.items()} for item in meta_pairs ]

        metajson_string = json.dumps(meta_pairs)
        logger.debug("Calling get_assets_by_metadata for model %s with query: >%s<", model_id, metajson_string)

        assets = self.api_asset.get_assets_by_metadata(model_id, metajson_string)
        return assets

    def change_tw_level(self, model_id: str, asset: Asset, tw_attribute: str, tw_level: str):
        twas = asset['trustworthinessAttributeSets']
        tw = \
            [v for k, v in twas.items() if
             v['attribute']['label'] == tw_attribute][0]
        tw['assertedTWLevel']['uri'] = \
            f'{tw["assertedTWLevel"]["uri"].rsplit("#")[0]}#TrustworthinessLevel{tw_level}'
        self.api_asset.update_twas_for_asset(model_id, asset.id, trustworthiness_assignment=tw)

    def undo_controls(self, control_changes, model_id: str = None):

        t0 = time.perf_counter()
        for control in control_changes:
            logger.debug(f"Undo controls for {control.uri}, {control}, {type(control)}")
            control.proposed = False
            self.api_asset.update_control_for_asset(model_id, control.asset_id, control)
        t = time.perf_counter() - t0
        logger.debug(f"UNDO controls ({len(control_changes)}) done in {t:.3f} sec")

    def undo_controls_fast(self, control_changes, model_id: str = None):
        """ use this method with new API, control_changes is now a dict not an
            object
        """

        uris = [x['cs'].uri for x in control_changes]
        logger.debug(f"UNDO controls for {uris}")
        t0 = time.perf_counter()
        for control in control_changes:
            control['cs_put']['proposed'] = False
            self.api_asset.update_control_for_asset(model_id, control['asset_id'], control['cs_put'])
        t = time.perf_counter() - t0
        logger.debug(f"UNDONE controls ({len(control_changes)}) done in {t:.3f} sec")

    def update_twas_v1(self, model_id: str, asset_id: str, twa_uri: str, tw_level: TWALevel,
                       dry_run: bool = True) -> bool:
        """
        Update the Trustworthiness Attribute (TWA) level for an asset.
        """

        payload = {
            "uri": twa_uri,
            "assertedTWLevel": {
                "uri": f"{self._TWA_LEVEL_STEM}{tw_level.pascal_case}",
            },
        }

        logger.debug("Updating TWA for asset=%s twa=%s level=%s",
                     asset_id, twa_uri[60:], tw_level.name,)

        if dry_run:
            logger.info("DRY RUN mode enabled, skipping TWA update")
            return False

        try:
            result = self.api_asset.update_twas_for_asset(model_id, asset_id, payload,)
        except Exception:
            logger.exception("Failed to update TWA for asset=%s twa=%s",
                             asset_id, twa_uri,)
            return False

        success = result == "completed"

        if not success:
            logger.warning("Unexpected API result for asset=%s: %s", asset_id, result,)

        return success

    def update_twas(self, model_id, asset_id, twa_uri, tw_level):
        STEM = "http://it-innovation.soton.ac.uk/ontologies/" \
                "trustworthiness/domain#TrustworthinessLevel"

        try:
            # check tw_level is valid
            tw_enum = TWALevel[tw_level.upper()]
        except (AttributeError, KeyError):
            logger.error(f"Invalid TWALevel provided: {tw_level}")
            return False

        # tw = {"uri": twa_uri, "assertedTWLevel": {"uri": f"{STEM}{tw_enum.name.title()}"}}
        tw = {"uri": twa_uri, "assertedTWLevel": {"uri": f"{STEM}{tw_enum.pascal_case}"}}

        try:
            result = self.api_asset.update_twas_for_asset(model_id, asset_id, tw)
            return result == 'completed'
        except Exception as e:
            logger.error(f"Failed to update TWA for asset {asset_id}: {e}")
            return False

    def do_twas(self, model_id: str = None, twa_change=None, cause: str = "", label: str = "", track: bool = True):

        logger.debug("DO TWAS")
        if track:
            logger.debug("TWA changes are tracked")
            self.twa_changes.append({"model_id": model_id,
                                     "cause": cause,
                                     "asset_id": twa_change["asset_id"], "asset_label": "Unknown label",
                                     "twa_key": twa_change["twa_uri"],
                                     "asserted_level_uri": twa_change["old_level"],
                                     "asserted_level_label": label,
                                     "changed_from": twa_change["old_level"],
                                     "changed_to": twa_change["new_level"]})
        logger.debug(f"{twa_change['twa_uri']} TWA will be changed: "
                     f"{twa_change['old_level']} --> {twa_change['new_level']}")
        twas_json = {"uri": twa_change["twa_uri"], "assertedTWLevel": {"uri": twa_change["new_level"]}}
        self.api_asset.update_twas_for_asset(model_id, twa_change["asset_id"], twas_json)

    def undo_twas(self, model_id: str = None):

        logger.debug("UNDO TWAS")
        logger.debug("get risk vector")
        self.calculate_runtime_risk_vector(model_id)

        t0 = time.perf_counter()
        tracks_size = len(self.twa_changes)
        for twa_change in self.twa_changes:
            twa_json = {"uri": twa_change["twa_key"], "assertedTWLevel": {
                "uri": twa_change["asserted_level_uri"]}}
            self.api_asset.update_twas_for_asset(twa_change["model_id"],
                                                 twa_change["asset_id"], twa_json)
        self.twa_changes = []
        t = time.perf_counter() - t0
        logger.debug(f"UNDO twas ({tracks_size}) done in {t:.3f} sec")
        self.calculate_runtime_risk_vector(model_id)

    def undo_twas_many(self, twas: List[TWA]):
        logger.debug(f"UNDO TWAs (many), number of TWAs to change: {len(twas)}")

        t0 = time.perf_counter()
        for twa in twas:
            logger.debug(f"Undoing TWA: {twa}")
            twa_json = {
                        "uri": twa.twa_key,
                        "assertedTWLevel": {
                            "uri": twa.asserted_level_uri
                            }
                    }
            logger.debug(f"Undoing TWA: {twa_json}")
            self.api_asset.update_twas_for_asset(twa.model_id, twa.asset_id, twa_json)

        t = time.perf_counter() - t0
        logger.debug(f"UNDO twas ({len(twas)}) done in {t:.3f} sec")

    def assets_summary(self, model_id, assets=None):
        if not assets:
            assets = self.get_assets(model_id)

        table = PrettyTable(["Asset Name"])
        for i, asset in enumerate(assets):
            if asset.asserted:
                table.add_row([asset.label])
        table.align = 'l'
        table.sortby = "Asset Name"

        return table

    def controls_summary(self, model_id, assets=None):
        if not assets:
            assets = self.get_assets(model_id)

        table = PrettyTable(["Located at", "Control Type", "Category"])
        active_ctrl = self.get_model_controls(model_id)
        for row in active_ctrl:
            table.add_row(row)
        table.align = 'l'
        table.sortby = "Located at"

        return table

    def twas_summary(self, model_id, assets=None):
        if not assets:
            assets = self.get_assets(model_id)

        table = PrettyTable(["Asset", "TWAs", "Level"])
        # table.set_style(TableStyle.MARKDOWN)
        for asset in assets:
            if not asset.asserted:
                continue
            first = True
            twas = self.get_asset_twas(asset.id, model_id)
            for twa_tuple in twas.items():
                twa_set = twa_tuple[1]
                if twa_set.asserted_tw_level.label != 'Safe':
                    table.add_row([asset.label if first else "--", twa_set.attribute.label,
                                   twa_set.asserted_tw_level.label])
                    # table.add_row([asset.label, twa_set.attribute.label, twa_set.asserted_tw_level.label])
                    first = False
            table.add_divider()
        return table

    def update_ms_impact_level(self, model_id, ms, impact_level, dry_run=True, track=False):
        """Update the impact lever of a given MS."""

        """
        api_threat.check update_misbehaviour_impact(model_id, ms_id, mss)
        MisbehaviourSet
        impact: misb.impact_level.label
        'impactLevel': 'domain#ImpactLevelNegligible'
        """

        # validate Impact level using ... Likelihood levels which are similar
        try:
            impact_enum = LikelihoodLevel[impact_level.upper()]
        except KeyError:
            logger.error(f"Invalid Impact Level provided: {impact_level}")
            return False

        uri_prefix = "http://it-innovation.soton.ac.uk/ontologies/trustworthiness/"
        new_impact_level_uri = uri_prefix + f"domain#ImpactLevel{impact_enum.pascal_case}"

        new_impact_level = Level(uri=new_impact_level_uri)

        existing_impact = ms.impact_level

        # create a minimal MisbehaviourSet, the id is not important
        ms_uri = uri_prefix + ms.uri
        updated_ms = MisbehaviourSet(uri=ms_uri, id="1234", impactLevel=new_impact_level)

        if dry_run:
            logger.warning("DRY RUN mode enabled, skipping Impact level update")
            return False

        try:
            result = self.update_misbehaviour_impact(model_id, updated_ms)
        except Exception as e:
            logger.error(
                    f"Failed to update MisbehaviourSet {ms.uri} in model {model_id[:8]}... "
                    f"with level {impact_level}: {e}"
            )
            return False

        success = result == "completed"

        if not success:
            logger.warning("Unexpected API result for asset=%s: %s", ms.uri, result,)

        # track changes if requested
        if track and existing_impact:
            # TODO not haging tracking of impact level changes yet
            # self._track_twa_change(model_id, asset_id, twa_uri, existing_twa)
            logger.warning("TODO Impact level changes tracking is not implemented yet")

        return success

    def relations_summary(self, model_id):
        asserted_rel = self.get_model_asserted_relations(model_id)
        table = PrettyTable(["From", "Type", "To"])
        for row in asserted_rel:
            table.add_row(row)
        table.align = 'l'
        table.sortby = "From"
        return table

    def export_model(self, model_id, filename="output"):
        logger.info(f"Starting export for model_id={model_id}...")
        try:
            data = self.api_model.export(model_id)
            if not data:
                raise ValueError("Received empty data")

            if not filename.endswith(".nq.gz"):
                output_file = f"{filename}.nq.gz"
            else:
                output_file = filename

            with open(output_file, "wb") as f:
                f.write(data)

            return output_file

        except Exception as e:
            logger.error(f"Failed to export model {model_id}: {e}")
            return None


class TWALevel(IntEnum):
    # "http://it-innovation.soton.ac.uk/ontologies/trustworthiness/domain#TrustworthinessLevelLow" = 1
    # use [87:]
    VERYLOW = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    VERYHIGH = 4
    SAFE = 5

    @property
    def toLikelihoodLevel(self):
        max_value = max(type(self))
        return TWALevel(max_value - self.value)

    @property
    def pascal_case(self):
        name = self.name.lower()
        return (
            f"Very{name[4:].capitalize()}"
            if name.startswith("very")
            else name.capitalize()
        )


class LikelihoodLevel(IntEnum):
    NEGLIGIBLE = 0
    VERYLOW = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    VERYHIGH = 5

    @property
    def toTWALevel(self):
        max_value = max(type(self))
        return TWALevel(max_value - self.value)

    @property
    def pascal_case(self):
        name = self.name.lower()
        return (
            f"Very{name[4:].capitalize()}"
            if name.startswith("very")
            else name.capitalize()
        )


class RiskLevel(IntEnum):
    # "http://it-innovation.soton.ac.uk/ontologies/trustworthiness/domain#RiskLevelVeryLow"
    # use [76:]
    VERYLOW = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    VERYHIGH = 5
