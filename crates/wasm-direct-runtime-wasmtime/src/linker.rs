use wasm_direct_bindgen_abi_wasmtime::bindings;
use wasm_direct_plugin_sdk::Plugin;
use wasmtime::{Result, component::Linker};

use crate::state::State;

pub(crate) fn add_to_linker<P>(linker: &mut Linker<State<P>>) -> Result<()>
where
    P: Plugin,
{
    #[inline]
    const fn host_getter<P>(state: &mut State<P>) -> &mut State<P>
    where
        P: Plugin,
    {
        state
    }

    macro_rules! link {
        ( wasi :: $package:ident :: $interface:ident ) => {{
            bindings::wasi::$package::$interface::add_to_linker::<
                State<P>,
                State<P>,
            >(linker, host_getter)?
        }};
        ( wasi :: $package:ident :: $interface:ident => Package ) => {{
            type Store = $crate::wasi::p2::$package::Store;

            #[inline]
            const fn host_getter<P>(state: &mut State<P>) -> &mut Store
            where
                P: Plugin,
            {
                &mut state.wasi.p2.$package
            }

            bindings::wasi::$package::$interface::add_to_linker::<
                State<P>,
                Store,
            >(linker, host_getter)?
        }};
        ( wasi :: $package:ident :: $interface:ident => Interface ) => {{
            type Store = $crate::wasi::p2::$package::$interface::Store;

            #[inline]
            const fn host_getter<P>(state: &mut State<P>) -> &mut Store
            where
                P: Plugin,
            {
                &mut state.wasi.p2.$package.$interface
            }

            bindings::wasi::$package::$interface::add_to_linker::<
                State<P>,
                Store,
            >(linker, host_getter)?
        }};
        ( wasi :: $package:ident :: $interface:ident { $( $field:ident : $value:expr , )* } ) => {{
            let mut options =
                bindings::wasi::$package::$interface::LinkOptions::default();
            {
                $(
                    options.$field($value);
                )*
            }
            bindings::wasi::$package::$interface::add_to_linker::<
                State<P>,
                State<P>,
            >(linker, &options, host_getter)?
        }};
        ( $package:ident :: $interface:ident ) => {{
            bindings::$package::$interface::add_to_linker::<State<P>, State<P>>(
                linker,
                host_getter,
            )?
        }};
        ( $package:ident :: $interface:ident => $state:ident ) => {{
            type Store<P> = $crate::$package::$interface::$state<P>;

            #[inline]
            const fn host_getter<P>(state: &mut State<P>) -> &mut Store<P>
            where
                P: Plugin,
            {
                &mut state.$package.$interface
            }

            bindings::$package::$interface::add_to_linker::<
                State<P>,
                Store<P>,
            >(linker, host_getter)?
        }};
    }

    // Core
    {
        link!(core::error);
        link!(core::filesystem => Store);
    }
    // Protocols
    {
        link!(proto::http);
        link!(proto::http_auth);
        link!(proto::http_metadata);
    }
    // WASI
    {
        // wasi:cli
        {
            link!(wasi::cli::environment);
            link!(wasi::cli::exit {
                cli_exit_with_code: false,
            });
            link!(wasi::cli::stderr);
            link!(wasi::cli::stdin);
            link!(wasi::cli::stdout);
            link!(wasi::cli::terminal_stderr);
            link!(wasi::cli::terminal_stdin);
            link!(wasi::cli::terminal_stdout);
            link!(wasi::cli::terminal_input);
            link!(wasi::cli::terminal_output);
        }
        // wasi:clock
        {
            link!(wasi::clocks::monotonic_clock);
            link!(wasi::clocks::wall_clock);
        }
        // wasi:filesystem
        {
            link!(wasi::filesystem::preopens);
            link!(wasi::filesystem::types);
        }
        // wasi:http
        {
            link!(wasi::http::outgoing_handler);
            link!(wasi::http::types {
                informational_outbound_responses: false,
            });
        }
        // wasi:io
        {
            link!(wasi::io::error => Interface);
            link!(wasi::io::poll => Interface);
            link!(wasi::io::streams);
        }
        // wasi:random
        {
            link!(wasi::random::insecure => Package);
            link!(wasi::random::insecure_seed => Package);
            link!(wasi::random::random => Package);
        }
        // wasi:sockets
        {
            link!(wasi::sockets::instance_network);
            link!(wasi::sockets::ip_name_lookup);
            link!(wasi::sockets::network {
                network_error_code: false,
            });
            link!(wasi::sockets::tcp);
            link!(wasi::sockets::tcp_create_socket);
            link!(wasi::sockets::udp);
            link!(wasi::sockets::udp_create_socket);
        }
    }
    Ok(())
}
