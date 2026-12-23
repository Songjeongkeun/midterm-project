# 실행 및 API 가이드

[프로젝트 소개](../README.md) · [모델 파일 구성](../backend/models/README.md) · [백엔드 의존성](../backend/requirements.txt)

아래 명령은 저장소 루트에서 시작합니다. 실제 분석에는 별도로 제공되는 두 모델의 가중치가 필요합니다. Gemini는 선택 사항입니다.

## 모델 파일 배치

모델 가중치는 용량과 라이선스 문제로 Git에 포함하지 않는다. 다른 컴퓨터에서 실행할 때는 저장소를 내려받은 뒤 아래 파일을 별도로 받아 같은 위치에 넣어야 한다.

```text
backend/models/
├── stage1_xgboost_bundle/
│   ├── xgb_model.json                    # 1차 XGBoost 가중치
│   ├── feature_names.json                # 341개 특징 순서
│   ├── xgb_threshold.json                # 1차 분류 임계값
│   └── stage1/                           # 특징 추출·런타임 코드
└── stage2/
    ├── best_model.pth                    # 2차 MalConv2 가중치
    ├── class_mapping.txt                 # 클래스 번호와 패밀리명
    ├── config.json                       # 모델 구조 설정
    ├── threshold.json                    # 2차 패밀리 신뢰도 임계값
    └── source/                           # MalConv2 추론 구조 코드
```

`stage1_xgboost_bundle`은 파일 일부만 복사하지 않고 번들 전체를 유지한다. `best_model.pth`가 없으면 2차 분석이 필요한 파일에서 오류가 표시된다. 모델 가중치는 사용자 업로드 파일이 아닌 신뢰할 수 있는 팀 제공본만 사용한다.

## 실행 방법

### 1. 백엔드 실행

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

백엔드는 `http://127.0.0.1:8000`에서 실행한다. API 문서는 `http://127.0.0.1:8000/docs`에서 확인한다.

### 2. 프런트엔드 실행

새 터미널에서 다음을 실행한다.

```bash
cd frontend
npm install
npm run dev
```

브라우저에서 `http://localhost:5173`을 연다. 프런트엔드는 기본적으로 `http://127.0.0.1:8000/api/v1`을 호출한다. 다른 백엔드 주소를 쓸 때는 `frontend/.env.local`에 다음처럼 설정한다.

```env
VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1
```

## Gemini AI 전문가 조언 설정

Gemini 기능은 선택 사항이다. API 키가 없어도 PE 검증, 1차·2차 모델 분석, 서버 제공 악성 유형 안내는 그대로 동작한다.

```bash
cd backend
cp .env.example .env
```

`backend/.env`에 API 키를 설정한다.

```env
GEMINI_API_KEY=발급받은_API_키
GEMINI_MODEL=gemini-flash-lite-latest
```

- 기본 모델은 짧은 방어 조언에 적합한 `gemini-flash-lite-latest`이다.
- Gemini에는 원본 PE 바이트, 추출 문자열, 파일명, 상대 경로를 보내지 않는다.
- 1·2차 분류 결과와 서버 제공 유형 안내만 전달한다.
- 동일 파일의 조언은 서버 메모리에 캐시하며, **다시 생성**을 누를 때만 새 요청을 보낸다.
- `.env`는 Git에 포함하지 않는다. API 키는 공유하거나 커밋하지 않는다.

## 1차 분류 기준

| 1차 점수 | 1차 결과 | 2차 모델 실행 |
| --- | --- | --- |
| 0.10 미만 | `Normal` | 실행하지 않음 |
| 0.10 이상 0.90 미만 | `Suspicious` | 실행함 |
| 0.90 이상 | `Malware` | 실행함 |

## API 요약

| 메서드 | 경로 | 설명 |
| --- | --- | --- |
| `POST` | `/api/v1/analyses/file` | 단일 파일 분석 작업 생성 |
| `POST` | `/api/v1/analyses/folder` | 다중 파일 폴더 분석 작업 생성 |
| `GET` | `/api/v1/analyses/{job_id}` | 현재 작업 결과 조회 |
| `GET` | `/api/v1/analyses/{job_id}/events` | SSE 진행률 이벤트 수신 |
| `DELETE` | `/api/v1/analyses/{job_id}` | 실행 중인 작업 취소 요청 |
| `GET` | `/api/v1/analyses/{job_id}/results/{index}/family-guidance` | 서버 제공 유형 안내 조회 |
| `POST` | `/api/v1/analyses/{job_id}/results/{index}/expert-advice` | Gemini AI 전문가 조언 생성 또는 캐시 조회 |

## 테스트와 빌드

백엔드 테스트는 다음과 같이 실행한다.

```bash
cd backend
source .venv/bin/activate
python -m pytest -q
```

프런트엔드 프로덕션 빌드는 다음과 같이 확인한다.

```bash
cd frontend
npm run build
```

## 보안 및 데이터 처리 원칙

- 업로드 파일은 분석 중에만 시스템 임시 디렉터리에 보관하고 작업 종료 후 삭제한다.
- 분석 결과와 Gemini 조언 캐시는 서버 메모리에만 보관하므로 서버 재시작 시 사라진다.
- 폴더 분석 중 한 파일이 실패해도 나머지 파일 분석은 계속 진행한다.
- `NaN`, `Infinity`처럼 유효하지 않은 2차 모델 점수는 결과로 노출하지 않고 안전한 오류 상태로 처리한다.
- 정적 분석 결과만으로 파일의 안전성이나 악성 여부를 확정하지 않는다. 위험 의심 파일은 실행하지 말고 신뢰할 수 있는 보안 도구 또는 보안 담당자와 함께 검토한다.
