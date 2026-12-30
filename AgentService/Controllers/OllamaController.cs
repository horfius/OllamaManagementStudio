using AgentService.Models;
using AgentService.Security;
using AgentService.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OllamaManagementStudio.Shared;

namespace AgentService.Controllers
{
    [ApiController]
    [Route("[controller]")]
    [Authorize(Policy = Scopes.Control)]
    public class OllamaController(IOllamaLifecycleManagement ollamaLifecycleManagement, OllamaWatchdog watchdog) : Controller
    {

        [HttpGet("health")]
        public ActionResult HealthCheck()
        {
            if (ollamaLifecycleManagement.GetServiceStatus(out var status, out var error).Succeeded())
            {
                // Starting is fine unless an earlier attempt has already failed
                if (status == IOllamaLifecycleManagement.ServiceStatus.RUNNING || (status == IOllamaLifecycleManagement.ServiceStatus.STARTING && error is null))
                    return Ok();
                else
                    return StatusCode(503, new { error });
            }

            return Problem(statusCode: 500);
        }

        [HttpGet("service")]
        public ActionResult GetServiceStatus()
        {
            if (ollamaLifecycleManagement.GetServiceStatus(out var status, out var error).Succeeded())
            {
                var health = watchdog.Current;
                return Json(new { status = status.ToString(), error, health.DownSince, health.Version });
            }

            return Problem(statusCode: 500);
        }

        [HttpGet("model")]
        public ActionResult GetCurrentModel()
        {
            var code = CheckCurrentModel(out var model);
            if (code == ResultCode.NO_VALUE_SET_FAILURE)
                return NotFound(new { error = "No model is selected." });
            else if (code.Failed())
                return code.ToGenericErrorResult();

            ollamaLifecycleManagement.GetModelStatus(out var status, out var error);
            return Json(new { model, status = status.ToString(), error });
        }

        [HttpPut("model/start")]
        public ActionResult StartModel([FromBody(EmptyBodyBehavior = Microsoft.AspNetCore.Mvc.ModelBinding.EmptyBodyBehavior.Allow)]LLMModelInfo? model)
        {
            var inputModelValidationStatus = model?.Validate() ?? ResultCode.NO_VALUE_SET_FAILURE;
            var curModelStatus = ollamaLifecycleManagement.GetCurrentModel(out var curModel);
            if (curModelStatus.Failed()) // Only require new model if the current model doesn't work
            {
                if (inputModelValidationStatus.Failed())
                    return inputModelValidationStatus.ToGenericErrorResult();
            }
            else
            {
                // Only send a failure message if the new model was set but failed validation
                if (inputModelValidationStatus.Failed() && inputModelValidationStatus != ResultCode.NO_VALUE_SET_FAILURE)
                    return inputModelValidationStatus.ToGenericErrorResult();
            }

            var selectionCode = inputModelValidationStatus.Succeeded() ? SelectModel(model!.Value) : CheckCurrentModel(out _);
            if (selectionCode.Failed())
                return selectionCode.ToGenericErrorResult();

            return ToActionResult(ollamaLifecycleManagement.StartModel());
        }

        [HttpPut("model/stop")]
        public ActionResult StopModel()
        {
            var code = CheckCurrentModel(out _);
            if (code.Failed())
                return code.ToGenericErrorResult();

            return ToActionResult(ollamaLifecycleManagement.StopModel());
        }

        [HttpPut("model")]
        public ActionResult SetModel([FromBody]LLMModelInfo modelInfo)
        {
            var validationCode = modelInfo.Validate();
            if (validationCode.Failed())
                return validationCode.ToGenericErrorResult();

            var updateCode = SelectModel(modelInfo);
            if (updateCode.Failed())
                return updateCode.ToGenericErrorResult();

            return Ok();
        }

        // Selecting a model replaces the current one, so the caller needs access to both
        private ResultCode SelectModel(LLMModelInfo model)
        {
            if (IsPermitted(model) == false || CheckCurrentModel(out _) == ResultCode.MODEL_NOT_PERMITTED)
                return ResultCode.MODEL_NOT_PERMITTED;

            return ollamaLifecycleManagement.SetCurrentModel(model);
        }

        private ResultCode CheckCurrentModel(out LLMModelInfo model)
        {
            var code = ollamaLifecycleManagement.GetCurrentModel(out model);
            return code.Succeeded() && IsPermitted(model) == false ? ResultCode.MODEL_NOT_PERMITTED : code;
        }

        private bool IsPermitted(LLMModelInfo model)
        {
            var allowed = HttpContext.Features.Get<AccessGrant>()?.Models ?? [];
            return model.TryGetReference(out var reference) && ModelName.IsAllowed(reference, allowed);
        }

        // 202 while the model is still being loaded or unloaded; GET model shows the progress
        private ActionResult ToActionResult(ResultCode code) => code switch
        {
            ResultCode.MODEL_STARTUP_IN_PROGRESS or ResultCode.MODEL_STOP_IN_PROGRESS => Accepted(),
            _ when code.Failed() => code.ToGenericErrorResult(),
            _ => Ok(),
        };
    }
}
