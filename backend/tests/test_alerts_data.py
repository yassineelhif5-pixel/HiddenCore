import pytest
from hidden_core.alerts import AlertIn,AlertManager
from hidden_core.data_sources import DataSourceConfig,DataSourceRegistry,TechnicalEventIn
def test_alert_deduplicates():
    manager=AlertManager(); alert=AlertIn(source="test",event_type="denied",severity="high",message="denied")
    a,created=manager.create(alert); b,again=manager.create(alert)
    assert created and not again and a.alert_id==b.alert_id
def test_data_ingestion_rejects_unapproved_fields():
    registry=DataSourceRegistry()
    registry.register(DataSourceConfig(source_id="mon",connector_type="custom",display_name="Monitoring",
        credential_reference="secret://monitor",approved_fields=["region"]))
    with pytest.raises(ValueError):
        registry.ingest(TechnicalEventIn(source_id="mon",event_type="usage",attributes={"prompt":"secret"}))
def test_identifiers_are_validated():
    config=DataSourceConfig(source_id="db",connector_type="sqlserver",display_name="DB",
        credential_reference="secret://db",approved_views=["v; DROP TABLE users"])
    with pytest.raises(ValueError): config.validate_identifiers()


def test_data_source_rejects_raw_credential_values():
    with pytest.raises(ValueError):
        DataSourceConfig(
            source_id="unsafe",
            connector_type="custom",
            display_name="Unsafe source",
            credential_reference="password=plain-text-secret",
        )


def test_data_source_accepts_secret_reference():
    config = DataSourceConfig(
        source_id="safe",
        connector_type="custom",
        display_name="Safe source",
        credential_reference="env:HC_SOURCE_TOKEN",
    )
    assert config.credential_reference == "env:HC_SOURCE_TOKEN"
