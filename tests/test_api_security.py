"""API integration tests for token enforcement and audit flow."""

from __future__ import annotations

import json
import os
from pathlib import Path

from fastapi.testclient import TestClient

from listguard.api import create_app


ROOT = Path(__file__).resolve().parents[1]
SAFE_LISTING = json.loads(
    (ROOT / 'fixtures' / 'listings' / 'safe_phone.json').read_text(encoding='utf-8')
)


def test_api_token_is_required_when_configured(tmp_path: Path) -> None:
    app = create_app(tmp_path / 'receipts.db', api_token='s3cret')
    client = TestClient(app)

    assert client.get('/health').status_code == 200
    assert client.post('/api/v1/moderate', json=SAFE_LISTING).status_code == 401
    assert (
        client.post(
            '/api/v1/moderate',
            json=SAFE_LISTING,
            headers={'Authorization': 'Bearer wrong'},
        ).status_code
        == 401
    )


def test_moderate_override_flow_and_private_database_permissions(tmp_path: Path) -> None:
    database = tmp_path / 'receipts.db'
    app = create_app(database, api_token='s3cret')
    client = TestClient(app)
    headers = {'Authorization': 'Bearer s3cret'}

    response = client.post('/api/v1/moderate', json=SAFE_LISTING, headers=headers)
    assert response.status_code == 200
    receipt = response.json()
    receipt_id = receipt['receipt_id']

    fetched = client.get(f'/api/v1/receipts/{receipt_id}', headers=headers)
    assert fetched.status_code == 200

    override = client.post(
        f'/api/v1/receipts/{receipt_id}/override',
        json={
            'operator_id': 'moderator-1',
            'decision': 'override',
            'action': 'queue',
            'reason': 'Manual review required.',
        },
        headers=headers,
    )
    assert override.status_code == 200
    assert override.json()['actor'] == 'human'
    assert override.json()['action'] == 'queue'

    accept = client.post(
        f'/api/v1/receipts/{receipt_id}/override',
        json={
            'operator_id': 'moderator-1',
            'decision': 'accept',
            'reason': 'Reviewed and accepted.',
        },
        headers=headers,
    )
    assert accept.status_code == 200
    assert (os.stat(database).st_mode & 0o777) == 0o600
