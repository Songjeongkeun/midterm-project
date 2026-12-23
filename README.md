<h1 align="center">너의 악성코드가 보여</h1>

<p align="center">
  <strong>Windows 실행 파일을 정적으로 분석하는 악성코드 탐지 웹 서비스</strong>
</p>

<p align="center">
  파일이나 폴더를 올리면 악성으로 의심되는 파일을 선별하고 예상 유형과 대응 방법을 알려줍니다.<br>
  두 모델의 판단이 엇갈린 경우와 유형을 특정하기 어려운 경우를 구분해 보여줍니다.
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white">
  <img alt="XGBoost" src="https://img.shields.io/badge/XGBoost-2B6E48?style=flat-square">
  <img alt="PyTorch" src="https://img.shields.io/badge/PyTorch-EE4C2C?style=flat-square&logo=pytorch&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white">
  <img alt="React" src="https://img.shields.io/badge/React-20232A?style=flat-square&logo=react&logoColor=61DAFB">
  <img alt="Gemini" src="https://img.shields.io/badge/Gemini-4267C7?style=flat-square&logo=googlegemini&logoColor=white">
</p>

<p align="center">
  <a href="#시연-화면">시연 화면</a> · <a href="#분석-흐름">분석 흐름</a> · <a href="#모델별-평가-결과">모델별 평가 결과</a> · <a href="#팀원별-역할">팀원별 역할</a>
</p>

## 시연 화면

| 01. 파일 또는 폴더 선택 | 02. 분석 진행 상황 |
| :---: | :---: |
| [![단일 파일과 폴더 중 분석 대상을 선택하는 화면](./docs/screenshots/start.png)](./docs/screenshots/start.png) | [![현재 분석 단계와 처리한 파일 수](./docs/screenshots/progress.png)](./docs/screenshots/progress.png) |
| **03. 폴더 내 파일별 결과** | **04. 단일 파일 상세 결과** |
| [![파일별 형식 검증과 두 모델의 분류 결과](./docs/screenshots/folder-results.png)](./docs/screenshots/folder-results.png) | [![한 파일의 PE 검증 결과와 XGBoost 점수, MalConv2 예측 유형](./docs/screenshots/file-result.png)](./docs/screenshots/file-result.png) |

## 주요 기능

- **파일·폴더 분석** · 파일을 실행하지 않고 내부 구조를 확인합니다. 폴더 안에 지원하지 않는 파일이나 손상된 파일이 있어도 나머지 분석은 계속합니다.
- **결과 비교** · 폴더 목록에서 확인이 필요한 파일을 찾고, 상세 화면에서 1차 모델의 점수와 2차 모델이 예측한 유형을 비교할 수 있습니다.
- **대응 안내** · 의심 유형별로 주의할 점과 확인할 항목을 제공합니다. 추가 설명이 필요하면 Gemini에 조언을 요청할 수 있습니다.

> 정적 분석만으로 파일의 안전성이나 감염 여부를 확정할 수 없습니다. 이 서비스는 파일을 치료하거나 격리하지 않습니다.

## 분석 흐름

```mermaid
flowchart LR
    A[파일 형식 확인] -->|유효한 PE| B[XGBoost]
    B -->|정상 범위| C[분석 종료]
    B -->|추가 확인 필요| D[MalConv2]
    D --> E[악성 유형 의심]
    D --> F[판정 충돌]
    D --> G[분류 불확실]
```

1차 모델은 Windows 실행 파일 형식인 PE에서 추출한 341개 특징으로 추가 분석이 필요한 파일을 선별합니다. 2차 모델은 선별된 파일의 바이트를 읽고 정상 클래스를 포함한 17개 범주 중 어떤 유형에 가까운지 예측합니다.

## 모델별 평가 결과

### 1차 · XGBoost

PEMML과 BODMAS의 중복 파일과 라벨을 확인한 뒤 학습 207,073건, 검증 25,884건, 테스트 25,884건으로 나눴습니다. 같은 테스트 세트에서 학습 데이터 구성에 따라 2차 분석으로 넘어가는 파일의 비율을 비교했습니다.

| 학습 데이터 | 악성 파일 중 2차로 전달한 비율 | 정상 파일 중 2차로 전달한 비율 |
| --- | ---: | ---: |
| PEMML | 99.83% | 1.95% |
| PEMML + BODMAS | 99.84% | 2.04% |

두 데이터셋을 함께 사용했을 때 악성 파일을 놓치는 비율은 소폭 줄었지만, 정상 파일도 더 많이 2차 분석으로 넘어갔습니다. [학습 및 비교 결과](./stage1/stage1_xgboost_training.ipynb)

### 2차 · MalConv2

BODMAS 테스트 세트 2,125건에서 17개 범주를 분류한 결과, 정확도는 **88.14%**, Macro F1은 **0.8744**였습니다. 두 모델은 서로 다른 과제와 테스트 세트로 평가했으므로 이 수치는 전체 서비스의 탐지 정확도가 아닙니다. [평가 기록](./backend/models/stage2/history.txt#L97) · [분류 목록](./backend/models/stage2/class_mapping.txt)

## 설계 과정에서 고민한 점

### 두 모델의 판단이 다르면 무엇을 보여줄까?

1차 모델이 위험을 의심했는데 2차 모델이 정상으로 분류한 경우에는 **판정 충돌**로 표시합니다. 반면 2차 모델의 신뢰도가 기준에 못 미치면 **분류 불확실**로 표시합니다. 두 경우 모두 특정 악성 유형으로 단정하지 않고, 사용자가 각 단계의 결과를 확인할 수 있게 했습니다.

[판정 로직](./backend/app/services/analysis_service.py#L466) · [상태별 테스트](./backend/tests/test_pe.py#L138)

### 대응 방법을 안내하려면 파일 원본까지 필요할까?

Gemini는 파일을 분류하지 않고 이미 나온 결과를 설명합니다. 조언을 요청할 때는 분류 결과와 점수, 서버에 준비된 유형별 안내만 전달합니다. 파일 원본과 이름, 경로, 파일에서 추출한 문자열은 보내지 않습니다. Gemini를 연결하지 않아도 파일 분석과 기본 안내는 이용할 수 있습니다.

[Gemini에 전달하는 항목](./backend/app/services/gemini_expert_advice_service.py#L68) · [유형별 안내](./backend/app/services/family_guidance_service.py)

## 기술 스택

| 구분 | 기술 | 활용 |
| --- | --- | --- |
| 데이터 처리 | Python, Pandas, NumPy, pefile | 데이터셋 검증과 PE 특징 추출 |
| 모델 | XGBoost, PyTorch | 1차 위험 선별과 2차 악성코드 유형 분류 |
| 백엔드 | FastAPI, Pydantic, SSE | 파일 분석 요청 처리, 결과 검증, 진행 상황 실시간 전송 |
| 프런트엔드 | React, Vite, Tailwind CSS | 파일 선택, 폴더 결과 목록, 파일별 상세 화면 |
| 대응 안내 | Gemini API | 분류 결과를 바탕으로 확인할 항목과 대응 순서 안내 |

## 팀원별 역할

| 팀원 | 주요 기여 |
| --- | --- |
| 송정근 | 프로젝트 총괄, 데이터셋 확보·구축, FastAPI 백엔드 개발과 모델 연동 |
| 김동권 | Figma 화면 설계와 React 프런트엔드 구현 |
| 심형준 | PE 정적 특징을 활용한 1차 XGBoost 모델 설계 |
| 양나영 | XGBoost 학습·평가, 분류 기준과 성능 지표 검증 |
| 이희승 | 원시 바이트를 활용한 2차 MalConv2 모델 설계 |
| 조주영 | 2차 모델 데이터셋 구성·전처리, 유형 분류 성능 평가와 개선 |

## 관련 문서

[실행 방법 및 API](./docs/setup.md) · [모델 파일 구성](./backend/models/README.md) · [1차 모델 학습 가이드](./stage1/STAGE1_README.md)

실제 분석에 필요한 모델 가중치는 저장소에 포함되어 있지 않습니다.
