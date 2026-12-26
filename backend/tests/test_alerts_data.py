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


def test_data_source_registry_bounds_source_cardinality():
    registry = DataSourceRegistry(max_sources=50)
    for index in range(50):
        registry.register(DataSourceConfig(
            source_id=f"source-{index}",
            connector_type="custom",
            display_name=f"Source {index}",
            credential_reference="secret://test/source",
        ))
    with pytest.raises(ValueError, match="Maximum number"):
        registry.register(DataSourceConfig(
            source_id="source-overflow",
            connector_type="custom",
            display_name="Overflow",
            credential_reference="secret://test/source",
        ))


def test_technical_event_rejects_unbounded_or_unsafe_attributes():
    with pytest.raises(ValueError):
        TechnicalEventIn(
            source_id="mon",
            event_type="usage",
            attributes={"x" * 64: "value"},
        )
    with pytest.raises(ValueError):
        TechnicalEventIn(
            source_id="mon",
            event_type="usage",
            attributes={"region": "x" * 257},
        )


def test_technical_event_limits_attribute_count():
    with pytest.raises(ValueError):
        TechnicalEventIn(
            source_id="mon",
            event_type="usage",
            attributes={f"field_{index}": index for index in range(101)},
        )


def test_alert_metadata_is_bounded_and_channels_are_unique():
    with pytest.raises(ValueError):
        AlertIn(
            source="test", event_type="security", severity="high",
            message="test", metadata={f"field_{index}": index for index in range(51)},
        )
    with pytest.raises(ValueError):
        AlertIn(
            source="test", event_type="security", severity="high",
            message="test", channels=["api", "api"],
        )


def test_alert_deduplication_state_is_bounded():
    manager = AlertManager(max_items=100)
    for index in range(150):
        manager.create(AlertIn(
            source="test",
            event_type=f"event-{index}",
            severity="info",
            message=f"message-{index}",
        ))
    assert len(manager.items) == 100
    assert len(manager.recent) <= 100
