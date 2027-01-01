from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    service_api_key: str


settings = Settings()
app = FastAPI()


def require_api_key(x_api_key: str = Header(default="")) -> None:
    if x_api_key != settings.service_api_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthorized")


@app.post("/v1/events", dependencies=[Depends(require_api_key)])
async def ingest(event: dict) -> dict:
    return {"accepted": True, "type": event.get("type")}
