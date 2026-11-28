//! 导出 Markdown 诊断报告。

use crate::analysis::{Flow, FlowStatus, StepState};
use crate::dhcp::format_clock;

pub fn build_report(flows: &[Flow], source: &str) -> String {
    let mut out = String::new();
    let total_packets: usize = flows.iter().map(|f| f.packets.len()).sum();
    let abnormal = flows
        .iter()
        .filter(|f| f.diag.status != FlowStatus::Ok)
        .count();

    out.push_str("# DHCP 抓包诊断报告\n\n");
    out.push_str(&format!("- 生成时间：{}\n", chrono::Local::now().format("%Y-%m-%d %H:%M:%S")));
    out.push_str(&format!("- 数据来源：{source}\n"));
    out.push_str(&format!(
        "- 报文总数：{total_packets}，客户端会话：{}，异常会话：{abnormal}\n\n",
        flows.len()
    ));

    out.push_str("## 一、总览\n\n");
    out.push_str("| 客户端 | MAC | 状态 | 卡在 | 分配地址 | 结论 |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- |\n");
    for f in flows {
        let blocked = f
            .diag
            .blocked_at
            .map(|s| s.title().to_string())
            .unwrap_or_else(|| "—".to_string());
        let ip = f
            .diag
            .lease_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "—".to_string());
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            esc(if f.hostname.is_empty() { "未知主机" } else { &f.hostname }),
            f.mac_str(),
            f.diag.status.label(),
            blocked,
            ip,
            esc(&f.diag.title)
        ));
    }
    out.push('\n');

    out.push_str("## 二、逐个会话详情\n\n");
    for (i, f) in flows.iter().enumerate() {
        out.push_str(&format!(
            "### {}. {}（{}）\n\n",
            i + 1,
            if f.hostname.is_empty() { "未知主机" } else { &f.hostname },
            f.mac_str()
        ));
        out.push_str(&format!(
            "- 状态：**{}**{}\n",
            f.diag.status.label(),
            f.diag
                .blocked_at
                .map(|s| format!("，卡在 {}（{}）", s.title(), s.cn()))
                .unwrap_or_default()
        ));
        out.push_str(&format!("- 结论：{}\n", f.diag.title));
        out.push_str(&format!("- 说明：{}\n", f.diag.subtitle));
        out.push_str(&format!(
            "- 事务：xid=0x{:08X}，抓到这个会话 {} 个报文，时间 {} → {}\n",
            f.xid,
            f.packets.len(),
            format_clock(f.first_ts),
            format_clock(f.last_ts)
        ));
        if let Some(ip) = f.diag.lease_ip {
            out.push_str(&format!("- 分配地址：{ip}\n"));
        }
        out.push('\n');

        out.push_str("| 步骤 | 状态 | 报文数 | 说明 |\n| --- | --- | --- | --- |\n");
        for s in &f.diag.steps {
            out.push_str(&format!(
                "| {} {} | {} | {} | {} |\n",
                s.step.index() + 1,
                s.step.title(),
                state_label(s.state),
                s.count,
                esc(if s.note.is_empty() { "—" } else { &s.note })
            ));
        }
        out.push('\n');

        if !f.diag.causes.is_empty() {
            out.push_str("**可能原因**\n\n");
            for c in &f.diag.causes {
                out.push_str(&format!("- {c}\n"));
            }
            out.push('\n');
        }
        if !f.diag.fixes.is_empty() {
            out.push_str("**排查建议**\n\n");
            for (n, c) in f.diag.fixes.iter().enumerate() {
                out.push_str(&format!("{}. {c}\n", n + 1));
            }
            out.push('\n');
        }
        if !f.diag.evidence.is_empty() {
            out.push_str("**证据 / 线索**\n\n");
            for c in &f.diag.evidence {
                out.push_str(&format!("- {c}\n"));
            }
            out.push('\n');
        }
        if !f.diag.extras.is_empty() {
            out.push_str("**附加报文**\n\n");
            for e in &f.diag.extras {
                out.push_str(&format!(
                    "- {}（{}）：{}\n",
                    e.msg.name(),
                    format_clock(e.ts),
                    e.note
                ));
            }
            out.push('\n');
        }

        out.push_str("**报文明细**\n\n");
        for p in &f.packets {
            out.push_str(&format!(
                "- `{}` {:<14} {}:{} → {}:{}  {}\n",
                format_clock(p.ts),
                p.msg_type.name(),
                p.src_ip,
                p.src_port,
                p.dst_ip,
                p.dst_port,
                p.summary()
            ));
        }
        out.push_str("\n---\n\n");
    }

    out.push_str("## 三、怎么读这份报告\n\n");
    out.push_str("DHCP 正常只有四步：**DISCOVER → OFFER → REQUEST → ACK**。\n");
    out.push_str("- 卡在 OFFER：客户端喊了，没有服务器回应。查服务器地址池、VLAN、中继、防火墙。\n");
    out.push_str("- 卡在 REQUEST：服务器给了地址，客户端没确认。查客户端是否收到 OFFER、地址是否冲突。\n");
    out.push_str("- 卡在 ACK：客户端确认了，服务器没回 ACK。查服务器租约数据库、单播回程、中继。\n");
    out.push_str("- NAK / DECLINE：地址冲突或请求了不属于本网段的地址。\n\n");
    out.push_str(&format!(
        "租期等时间信息按抓包时间换算；判定「卡住」的阈值为 {} 秒。\n",
        crate::analysis::STUCK_AFTER_SECS
    ));

    out
}

fn state_label(s: StepState) -> &'static str {
    match s {
        StepState::Done => "已完成",
        StepState::Pending => "等待中",
        StepState::Stuck => "超时",
        StepState::Failed => "失败",
        StepState::Skipped => "跳过（续租）",
        StepState::Missing => "未发生",
    }
}

fn esc(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}
