#[path = "bench_utils.rs"]
mod bench_utils;

use bench_utils::setup_scenario;
use divan::Bencher;
use tokio::runtime::Runtime;

fn main() {
    divan::main();
}

#[divan::bench(args = [5, 10, 20, 30, 100])]
fn per_agent_calls(bencher: Bencher, n_peers: usize) {
    let rt = Runtime::new().unwrap();
    let scenario = rt.block_on(setup_scenario(n_peers, 0));

    bencher.bench_local(|| {
        rt.block_on(async {
            for agent_id in &scenario.agents {
                std::hint::black_box(
                    scenario
                        .keyhive
                        .event_digests_for_agent(*agent_id)
                        .await
                        .expect("selects events"),
                );
            }
        });
    });
}

/// Nothing changed since the last call: answered from the cache.
#[divan::bench(args = [5, 10, 20, 30, 100])]
fn all_agents_unchanged(bencher: Bencher, n_peers: usize) {
    let rt = Runtime::new().unwrap();
    let scenario = rt.block_on(setup_scenario(n_peers, 0));
    rt.block_on(scenario.keyhive.all_agent_events())
        .expect("selects events");

    bencher.bench_local(|| {
        rt.block_on(async {
            std::hint::black_box(
                scenario
                    .keyhive
                    .all_agent_events()
                    .await
                    .expect("selects events"),
            );
        });
    });
}

/// One prekey op arrived since the last call: rebuilt.
#[divan::bench(args = [5, 10, 20, 30, 100])]
fn all_agents_after_a_change(bencher: Bencher, n_peers: usize) {
    let rt = Runtime::new().unwrap();
    let scenario = rt.block_on(setup_scenario(n_peers, 0));

    bencher
        .with_inputs(|| {
            rt.block_on(scenario.keyhive.expand_prekeys())
                .expect("expands prekeys")
        })
        .bench_local_values(|_| {
            rt.block_on(async {
                std::hint::black_box(
                    scenario
                        .keyhive
                        .all_agent_events()
                        .await
                        .expect("selects events"),
                );
            });
        });
}
