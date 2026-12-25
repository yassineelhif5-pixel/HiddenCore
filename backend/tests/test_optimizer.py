from hidden_core.optimizer import OptimizationRequest,recommend
def test_optimizer_picks_cheaper_candidate_with_quality_floor():
    req=OptimizationRequest(task_type="classification",current_model_id="premium",input_tokens=100000,
        output_tokens=10000,minimum_quality=.9,candidates=[
        {"model_id":"premium","provider":"p","input_usd_per_million":10,"output_usd_per_million":20,"quality_score":.99,"estimated_latency_ms":500},
        {"model_id":"cheap","provider":"q","input_usd_per_million":1,"output_usd_per_million":2,"quality_score":.92,"estimated_latency_ms":300}])
    result=recommend(req)
    assert result.recommended_model_id=="cheap" and result.estimated_savings_usd>0
def test_optimizer_respects_region():
    req=OptimizationRequest(task_type="reasoning",current_model_id="m",input_tokens=1,output_tokens=1,
        required_region="eu",candidates=[{"model_id":"m","provider":"p","input_usd_per_million":1,
        "output_usd_per_million":1,"quality_score":1,"estimated_latency_ms":1,"data_region":"us"}])
    assert recommend(req).recommendation=="no_eligible_candidate"
