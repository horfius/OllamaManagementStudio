using Microsoft.AspNetCore.Mvc;

namespace AgentService
{
    public enum ResultCode : uint
    {
        // All success codes have the MSB set to 1
        GENERAL_SUCCESS = 0x80000000,

        // All user related input errors have the 2nd MSB set to 1, otherwise assumed server related
        GENERAL_USER_ERROR = 0x40000000,

        // All failure codes have the MSB set to 0
        GENERAL_FAILURE = 0,

        NO_VALUE_SET_FAILURE = 1 | GENERAL_USER_ERROR,

        #region Validation Codes

        VALIDATION_SUCCEEDED = 1000 | GENERAL_SUCCESS,

        VALIDATION_NAME_FAILED = 1001 | GENERAL_USER_ERROR,

        VALIDATION_URL_FAILED = 1002 | GENERAL_USER_ERROR,

        VALIDATION_TAG_FAILED = 1003 | GENERAL_USER_ERROR,

        VALIDATION_INPUT_TYPES_FAILED = 1004 | GENERAL_USER_ERROR,

        #endregion

        #region Model Startup Codes

        MODEL_STARTUP_SUCCEEDED = 2000 | GENERAL_SUCCESS,

        // Loading a model can take minutes
        MODEL_STARTUP_IN_PROGRESS = 2001 | GENERAL_SUCCESS,

        MODEL_STARTUP_FAILED_MODEL_NOT_FOUND = 2006 | GENERAL_USER_ERROR,

        #endregion

        #region Model Stop Codes

        MODEL_STOP_SUCCEEDED = 3000 | GENERAL_SUCCESS,

        MODEL_STOP_IN_PROGRESS = 3001 | GENERAL_SUCCESS,

        #endregion

        #region Misc. Codes

        UPDATE_VALUE_FAILED_UNKNOWN = 10001,

        MODEL_NOT_PERMITTED = 10004 | GENERAL_USER_ERROR,

        #endregion
    }

    public static class ResultCodesMethods
    {
        public static bool Succeeded(this ResultCode code) => ((uint)code & (uint)ResultCode.GENERAL_SUCCESS) == (uint)ResultCode.GENERAL_SUCCESS;

        public static bool Failed(this ResultCode code) => ((uint)code & (uint)ResultCode.GENERAL_SUCCESS) == 0;

        public static bool IsUserError(this ResultCode code) => ((uint)code & (uint)ResultCode.GENERAL_USER_ERROR) == (uint)ResultCode.GENERAL_USER_ERROR;

        public static uint WithoutSuccess(this ResultCode code) => ((uint)code & ~(uint)ResultCode.GENERAL_SUCCESS);

        public static uint WithoutUserError(this ResultCode code) => ((uint)code & ~(uint)ResultCode.GENERAL_USER_ERROR);

        public static ActionResult ToGenericErrorResult(this ResultCode code)
        {
            if (code == ResultCode.MODEL_NOT_PERMITTED)
                return new ObjectResult(new { error = "You do not have access to this model." }) { StatusCode = 403 };
            else if (code.IsUserError())
                return new BadRequestObjectResult($"Failed from user input with code={code.WithoutUserError()} name={Enum.GetName(code)}");
            else
                return new ObjectResult(new ProblemDetails()
                {
                    Detail = $"Failed due to server error with code={(uint)code}",
                    Status = 500
                });
        }
    }
}
