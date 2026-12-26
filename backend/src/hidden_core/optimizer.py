"""Cost comparison engine; recommendations never switch a live model."""
from typing import Literal
from pydantic import BaseModel, Field
class ModelCandidate(BaseModel):
    model_id:str=Field(min_length=1,max_length=160)
    provider:str=Field(min_length=1,max_length=80)
    input_usd_per_million:float=Field(ge=0)
    output_usd_per_million:float=Field(ge=0)
    quality_score:float=Field(ge=0,le=1)
    estimated_latency_ms:int=Field(ge=0)
    data_region:str="unspecified"
    local:bool=False
class OptimizationRequest(BaseModel):
    task_type:Literal["classification","extraction","summarization","reasoning","generation"]
    current_model_id:str
    input_tokens:int=Field(ge=0)
    output_tokens:int=Field(ge=0)
    minimum_quality:float=Field(default=.8,ge=0,le=1)
    maximum_latency_ms:int|None=Field(default=None,ge=0)
    required_region:str|None=None
    require_local:bool=False
    candidates:list[ModelCandidate]=Field(min_length=1,max_length=100)
class ModelCost(BaseModel):
    model_id:str; provider:str; estimated_cost_usd:float; quality_score:float
    estimated_latency_ms:int; eligible:bool; exclusion_reasons:list[str]
class OptimizationRecommendation(BaseModel):
    current_model_id:str; recommended_model_id:str|None
    current_estimated_cost_usd:float|None; recommended_estimated_cost_usd:float|None
    estimated_savings_usd:float; estimated_savings_percent:float
    recommendation:Literal["keep_current","switch_candidate","no_eligible_candidate"]
    reasons:list[str]; candidates:list[ModelCost]
    execution_mode:Literal["recommendation_only"]="recommendation_only"
def cost(c,ins,outs):
    return round((ins*c.input_usd_per_million+outs*c.output_usd_per_million)/1_000_000,8)
def recommend(req):
    current=next((x for x in req.candidates if x.model_id==req.current_model_id),None)
    current_cost=cost(current,req.input_tokens,req.output_tokens) if current else None
    results=[]; eligible=[]
    for c in req.candidates:
        reasons=[]
        if c.quality_score<req.minimum_quality: reasons.append("quality_below_minimum")
        if req.maximum_latency_ms is not None and c.estimated_latency_ms>req.maximum_latency_ms: reasons.append("latency_above_limit")
        if req.required_region and c.data_region!=req.required_region: reasons.append("data_region_mismatch")
        if req.require_local and not c.local: reasons.append("local_execution_required")
        amount=cost(c,req.input_tokens,req.output_tokens)
        results.append(ModelCost(model_id=c.model_id,provider=c.provider,estimated_cost_usd=amount,
            quality_score=c.quality_score,estimated_latency_ms=c.estimated_latency_ms,
            eligible=not reasons,exclusion_reasons=reasons))
        if not reasons: eligible.append((c,amount))
    if not eligible:
        return OptimizationRecommendation(current_model_id=req.current_model_id,recommended_model_id=None,
            current_estimated_cost_usd=current_cost,recommended_estimated_cost_usd=None,
            estimated_savings_usd=0,estimated_savings_percent=0,recommendation="no_eligible_candidate",
            reasons=["No candidate meets all declared constraints."],candidates=results)
    best,best_cost=min(eligible,key=lambda x:(x[1],-x[0].quality_score,x[0].estimated_latency_ms,x[0].model_id))
    if current_cost is None:
        return OptimizationRecommendation(current_model_id=req.current_model_id,recommended_model_id=best.model_id,
            current_estimated_cost_usd=None,recommended_estimated_cost_usd=best_cost,
            estimated_savings_usd=0,estimated_savings_percent=0,recommendation="switch_candidate",
            reasons=["Current model price is missing; savings cannot be calculated."],candidates=results)
    saving=max(0,round(current_cost-best_cost,8)); pct=round(saving/current_cost*100,2) if current_cost else 0
    if best.model_id==req.current_model_id or best_cost>=current_cost:
        action,model,amount,saving,pct="keep_current",req.current_model_id,current_cost,0,0
        reasons=["No eligible candidate is cheaper than the current model."]
    else:
        action,model,amount="switch_candidate",best.model_id,best_cost
        reasons=["Candidate satisfies declared constraints; validate quality on representative evaluations."]
    return OptimizationRecommendation(current_model_id=req.current_model_id,recommended_model_id=model,
        current_estimated_cost_usd=current_cost,recommended_estimated_cost_usd=amount,
        estimated_savings_usd=saving,estimated_savings_percent=pct,recommendation=action,
        reasons=reasons,candidates=results)
