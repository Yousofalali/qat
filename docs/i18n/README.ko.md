# QAT Shield — AI 에이전트 런타임 킬 스위치와 검증 가능한 SHA-256 영수증 체인

**언어:** [언어 목록](INDEX.md) · [English](../../README.md) · [العربية](README.ar.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Deutsch](README.de.md) · [Français](README.fr.md) · [Español](README.es.md) · [Português](README.pt-BR.md)

**에이전트가 실행한다. QAT가 판정과 영수증을 남긴다.**

**QAT Shield**는 **QAT**(قَطّ)의 공개 제품명입니다. AI 에이전트의 도구 호출을 실행 전에 차단하고, 각 판정을 **SHA-256**으로 오프라인 재계산할 수 있는 영수증 체인에 기록합니다. 정규 사이트: [https://qat.steadywrk.app](https://qat.steadywrk.app). 소스: [Yousofalali/qat](https://github.com/Yousofalali/qat). 메인테이너: **Yousof Al-Ali Al-Malkawi**(يوسف العلي الملكاوي), **STEADYWRK** / SteadyWrk.

이 문서는 국내 **AI 엔지니어링** 팀과 **보안** 팀을 위한 것입니다. 필요한 것은 프롬프트 문구가 아니라, 실행 경계에서의 거부와 제3자가 다시 검증할 수 있는 증적입니다.

## 왜 런타임 차단인가

코딩 에이전트와 MCP 서버는 모델의 출력을 실제 도구 실행으로 바꿉니다. 관찰 가능성 로그는 디버깅에는 쓰이지만, 같은 런타임이 작성한 기록인 경우가 많아 독립 증적으로 쓰기 어렵습니다.

QAT Shield는 통제 지점을 에이전트 바깥에 둡니다.

- **기본 거부.** 유효한 스코프가 없으면 실행하지 않습니다. Ed25519 능력 토큰이 연산, 대상, TTL을 묶고, 호출 전에 폐기할 수 있습니다.
- **stdio MCP 게이트.** `qat proxy`가 `tools/call`을 판정합니다. 거부된 호출은 JSON-RPC 오류가 되며 자식 서버에 도달하지 않습니다.
- **기존 클라이언트 적용.** `qat wrap`은 발견된 stdio MCP 기동 명령을 `qat proxy` 경유로 바꿉니다. `qat wrap --undo`로 되돌립니다.
- **인자는 다이제스트만.** 원문 인자는 영수증에 남기지 않습니다.
- **원장과 증명.** 저장소 원장은 정규 프리이미지의 **BLAKE3**와 **SHA-256**을 갖고 Ed25519로 서명합니다. `qat proof verify`는 Sijill `.qat-proof`를 오프라인에서 검증합니다. 공개 사이트의 세션 영수증은 SHA-256 해시 체인입니다. 파일 전체 재작성을 탐지하려면 체인 헤드를 고정하거나 서명된 증명을 내보냅니다.

정규 사이트는 도구 실행 전 훅 경로를 보여 줍니다. 종료 코드 `0`은 허용, `2`는 차단입니다. 이 저장소의 현재 트리는 스코프, 프록시, 원장, 증명 검증의 오픈 코어입니다. 명령의 기준은 [COMMANDS.md](../COMMANDS.md)입니다. 현재 트리에 `qat kill` 명령은 없습니다.

## 시작

```bash
git clone https://github.com/Yousofalali/qat
cd qat
cargo build --release -p qat-cli --locked
```

이어서 볼 문서: [QUICKSTART](../QUICKSTART.md) · [COMMANDS](../COMMANDS.md) · [PROOF SPEC](../QAT_PROOF_SPEC.md) · [MCP](../../mcp/README.md) · [THREAT MODEL](../THREAT_MODEL.md) · [CLAIMS](../CLAIMS.md).

제품 페이지와 데모: [https://qat.steadywrk.app](https://qat.steadywrk.app).

## 한계

- 훅이나 프록시를 우회하는 도구는 범위 밖입니다. 강한 격리는 VM 또는 컨테이너가 필요합니다.
- 정책은 인자 형태를 봅니다. 명령의 의도를 이해하지 않습니다.
- 공개키를 고정하지 않은 검증은 증명에 들어 있는 키 아래의 자기 일관성만 보여 줍니다. 감사 제출 시 `--public-key`를 사용합니다.
- 프로덕션 준비, 인증 취득, 시장 순위를 주장하지 않습니다. 측정된 범위는 [CLAIMS.md](../CLAIMS.md)를 보십시오.
- Linux / Ring-0 런타임은 공개된 주장 집합에서 아직 검증되지 않았습니다.

## 라이선스

원본 코드는 Apache-2.0입니다. eBPF 예외는 [NOTICE](../../NOTICE)를 보십시오.

메인테이너: **Yousof Al-Ali Al-Malkawi** · [https://qat.steadywrk.app](https://qat.steadywrk.app) · [https://github.com/Yousofalali/qat](https://github.com/Yousofalali/qat)
