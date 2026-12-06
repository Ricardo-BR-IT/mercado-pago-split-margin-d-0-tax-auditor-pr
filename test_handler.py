from decimal import Decimal
import pytest
from handler import execute_action, handle_webhook, validate_cnpj, verify_mp_signature

def test_reconcile_marketplace_splits_primary() -> None:
    payload = {
        "merchant_id": "MP_BR_998124039",
        "liberation_profile": "D+0_ANTIPICACAO",
        "gross_volume_brl": 185400.5,
        "piX_share_percentage": 68.4,
        "split_commission_target": 8.5,
        "auto_reconcile_enabled": True
    }
    tenant_ctx = {"access_token": "TEST_TOKEN_123"}
    
    result = execute_action("reconcile_marketplace_splits", payload, tenant_ctx)
    
    assert result["merchant_id"] == "MP_BR_998124039"
    assert result["reconciliation_status"] in ["RECONCILED_SUCCESS", "DISCREPANCY_DETECTED", "AUTO_CORRECTED_LEDGER"]
    assert isinstance(result["expected_platform_commission_brl"], float)
    assert isinstance(result["actual_platform_commission_brl"], float)
    assert isinstance(result["estimated_fee_leakage_brl"], float)
    assert result["api_sync_status"] == "AUTHENTICATED_READY_FOR_MP_SYNC"
    assert "margin_audit_details" in result
    
    audit = result["margin_audit_details"]
    assert audit["gross_volume_brl"] == 185400.50
    assert "net_settlement_brl" in audit
    assert "effective_margin_percentage" in audit

def test_secondary_actions_and_edges() -> None:
    # Test calculate_liberation_margin
    calc_payload = {
        "merchant_id": "MP_BR_SUB_111",
        "gross_volume_brl": 50000.00,
        "piX_share_percentage": 50.0,
        "liberation_profile": "D+30_STANDARD"
    }
    calc_res = execute_action("calculate_liberation_margin", calc_payload, {})
    assert calc_res["merchant_id"] == "MP_BR_SUB_111"
    assert calc_res["gross_volume_brl"] == 50000.00
    assert calc_res["anticipation_fee"] == 0.00

    # Test audit_chargeback_evidence
    chargeback_payload = {
        "transaction_id": "TX-DISPUTE-999",
        "evidence_documents": ["tracking_log", "invoice_nfe"]
    }
    cb_res = execute_action("audit_chargeback_evidence", chargeback_payload, {})
    assert cb_res["transaction_id"] == "TX-DISPUTE-999"
    assert cb_res["evidence_completeness_score"] == 80
    assert cb_res["dispute_win_probability"] == "HIGH"

    # Test unknown action fallback
    fallback_res = execute_action("unknown_custom_action", {"merchant_id": "MP_FB"}, {})
    assert fallback_res["status"] == "SUCCESS"
    assert fallback_res["action_executed"] == "unknown_custom_action"

def test_handle_webhook_integration() -> None:
    payload = {
        "merchant_id": "MP_WH_555",
        "gross_volume_brl": 12345.67,
        "piX_share_percentage": 75.0,
        "split_commission_target": 5.0,
        "liberation_profile": "D+0"
    }
    tenant_ctx = {}
    
    # Test payment event routing
    webhook_res_payment = handle_webhook("payment.created", payload, tenant_ctx)
    assert webhook_res_payment["handled"] is True
    assert webhook_res_payment["event_type"] == "payment.created"
    assert webhook_res_payment["routed_action"] == "reconcile_marketplace_splits"
    assert "execution_summary" in webhook_res_payment

    # Test chargeback event routing
    webhook_res_cb = handle_webhook("chargeback.dispute", payload, tenant_ctx)
    assert webhook_res_cb["handled"] is True
    assert webhook_res_cb["routed_action"] == "audit_chargeback_evidence"

    # Test default/other event routing
    webhook_res_other = handle_webhook("subscription.updated", payload, tenant_ctx)
    assert webhook_res_other["handled"] is True
    assert webhook_res_other["routed_action"] == "calculate_liberation_margin"

def test_boundaries_zeros_and_validation() -> None:
    # Zero volume boundary
    zero_payload = {
        "merchant_id": "MP_ZERO_00",
        "gross_volume_brl": 0.0,
        "piX_share_percentage": 100.0,
        "split_commission_target": 10.0,
        "liberation_profile": "D+0"
    }
    zero_res = execute_action("calculate_liberation_margin", zero_payload, {})
    assert zero_res["gross_volume_brl"] == 0.0
    assert zero_res["net_settlement_brl"] == 0.0
    assert zero_res["effective_margin_percentage"] == 0.0

    # Invalid CNPJ validation check (helper used externally or logically)
    assert validate_cnpj("00.000.000/0000-00") is False
    assert validate_cnpj("11.111.111/1111-11") is False
    assert validate_cnpj("ABCDEFGHIJKLMN") is False

    # Signature verification bypass / fail test
    assert verify_mp_signature("body", "", "secret") is True
    assert verify_mp_signature("body", "ts=123,v1=invalidhash", "secret") is False