/*!
 * Pixelated Origin Lock admin helpers: copy buttons, show/hide secrets, confirmations.
 * Copyright (C) 2026 Pixelated (https://pixelated.com.au), Australian Business Number (ABN) 63 404 386 031. Licensed under GPL-3.0-or-later.
 */
( function () {
	'use strict';
	var strings = window.pxolAdmin || {};

	document.addEventListener( 'click', function ( event ) {
		var target = event.target;

		if ( target.classList.contains( 'pxol-copy-button' ) ) {
			var container = target.closest( '.pxol-copy, .pxol-code' );
			var field = container && container.querySelector( '.pxol-copy-value' );
			if ( ! field ) {
				return;
			}
			var text = field.value;
			var done = function () {
				var original = target.textContent;
				target.textContent = strings.copied || 'Copied';
				setTimeout( function () {
					target.textContent = original;
				}, 1500 );
			};
			if ( navigator.clipboard && window.isSecureContext ) {
				navigator.clipboard.writeText( text ).then( done );
			} else {
				var temp = document.createElement( 'textarea' );
				temp.value = text;
				document.body.appendChild( temp );
				temp.select();
				document.execCommand( 'copy' );
				document.body.removeChild( temp );
				done();
			}
		}

		if ( target.classList.contains( 'pxol-toggle' ) ) {
			var input = target.closest( '.pxol-copy' ).querySelector( 'input' );
			var hidden = 'password' === input.type;
			input.type = hidden ? 'text' : 'password';
			target.textContent = hidden ? ( strings.hide || 'Hide' ) : ( strings.show || 'Show' );
		}
	} );

	// Place "?" popovers next to their button instead of the middle of the screen.
	document.addEventListener( 'toggle', function ( event ) {
		var pop = event.target;
		if ( ! pop.classList || ! pop.classList.contains( 'pxol-popover' ) || 'open' !== event.newState ) {
			return;
		}
		var button = document.querySelector( '[popovertarget="' + pop.id + '"]' );
		if ( ! button ) {
			return;
		}
		var rect = button.getBoundingClientRect();
		var left = Math.min( rect.left, window.innerWidth - pop.offsetWidth - 12 );
		pop.style.margin = '0';
		pop.style.top = ( rect.bottom + 6 ) + 'px';
		pop.style.left = Math.max( 12, left ) + 'px';
	}, true );

	// Connect to Cloudflare without leaving the page; the result appears above the button.
	document.addEventListener( 'submit', function ( event ) {
		var form = event.target;
		if ( ! form.classList.contains( 'pxol-connect-form' ) || ! window.fetch || ! strings.ajaxUrl ) {
			return;
		}
		event.preventDefault();
		var box = form.closest( '.pxol-connect' );
		var result = form.querySelector( '.pxol-connect-result' );
		var button = form.querySelector( '[type="submit"]' );
		var spinner = form.querySelector( '.spinner' );
		var working = form.querySelector( '.pxol-connect-working' );
		var data = new FormData( form );
		data.set( 'action', 'pxol_connect' );
		button.disabled = true;
		spinner.classList.add( 'is-active' );
		working.hidden = false;
		result.innerHTML = '';
		window.fetch( strings.ajaxUrl, { method: 'POST', body: data, credentials: 'same-origin' } )
			.then( function ( response ) {
				return response.json().catch( function () {
					return { success: false, data: { html: '<div class="notice notice-error inline"><p>' + ( strings.connectFailed || 'The request failed.' ) + '</p></div>' } };
				} );
			} )
			.then( function ( json ) {
				result.innerHTML = ( json.data && json.data.html ) || '';
				if ( ! json.success ) {
					button.disabled = false;
					return;
				}
				var token = form.querySelector( '#pxol-token' );
				if ( token ) {
					token.value = '';
				}
				box.querySelectorAll( '.pxol-connect-setup' ).forEach( function ( el ) {
					el.hidden = true;
				} );
				form.querySelector( '.pxol-connect-actions' ).style.display = 'none';
				document.querySelectorAll( '[data-pxol-continue]' ).forEach( function ( el ) {
					el.disabled = false;
				} );
				document.querySelectorAll( '[data-pxol-continue-hint]' ).forEach( function ( el ) {
					el.hidden = true;
				} );
				if ( '1' === box.getAttribute( 'data-pxol-reload' ) ) {
					var again = document.createElement( 'p' );
					again.innerHTML = '<a class="button" href="' + window.location.href.replace( /"/g, '%22' ) + '">' + ( strings.refresh || 'Refresh the page' ) + '</a>';
					result.appendChild( again );
				}
			} )
			.catch( function () {
				result.innerHTML = '<div class="notice notice-error inline"><p>' + ( strings.connectFailed || 'The request failed.' ) + '</p></div>';
				button.disabled = false;
			} )
			.then( function () {
				spinner.classList.remove( 'is-active' );
				working.hidden = true;
			} );
	} );

	document.addEventListener( 'submit', function ( event ) {
		if ( event.target.classList.contains( 'pxol-confirm' ) && ! window.confirm( event.target.getAttribute( 'data-pxol-confirm' ) || strings.confirm || 'Are you sure?' ) ) {
			event.preventDefault();
		}
	} );

	document.addEventListener( 'change', function ( event ) {
		if ( 'checkbox' === event.target.type && 'pxol[method][]' === event.target.name ) {
			var box = event.target.closest( '.pxol-choice' );
			if ( box ) {
				box.classList.toggle( 'is-selected', event.target.checked );
			}
			return;
		}
		if ( 'radio' !== event.target.type ) {
			return;
		}
		var name = event.target.name;
		document.querySelectorAll( 'input[type="radio"]' ).forEach( function ( radio ) {
			if ( radio.name === name ) {
				var choice = radio.closest( '.pxol-choice' );
				if ( choice ) {
					choice.classList.toggle( 'is-selected', radio.checked );
				}
			}
		} );
	} );

	// Hints: close or ignore without reloading the page (the form still works without JavaScript).
	document.addEventListener( 'submit', function ( event ) {
		var form = event.target;
		if ( ! form.classList.contains( 'pxol-hint-form' ) || ! window.fetch || ! strings.ajaxUrl ) {
			return;
		}
		event.preventDefault();
		var data = new FormData( form );
		data.set( 'action', 'pxol_hint' );
		data.set( 'pxol_how', event.submitter && event.submitter.value ? event.submitter.value : 'close' );
		window.fetch( strings.ajaxUrl, { method: 'POST', body: data, credentials: 'same-origin' } );
		var hint = form.closest( '.pxol-hint' );
		if ( hint ) {
			hint.remove();
		}
	} );

	// Security checks: hide or show a check without reloading the page (the form still works without JavaScript).
	document.addEventListener( 'submit', function ( event ) {
		var form = event.target;
		var card = form.closest( '.pxol-security-checks' );
		if ( ! card || ! form.elements.action || 'pxol_check_visibility' !== form.elements.action.value || ! window.fetch || ! strings.ajaxUrl ) {
			return;
		}
		event.preventDefault();
		var folded = card.querySelector( '.pxol-checks-body details' );
		var open = folded ? folded.open : false;
		card.querySelectorAll( '.pxol-checks input[type="submit"]' ).forEach( function ( button ) {
			button.disabled = true;
		} );
		window.fetch( strings.ajaxUrl, { method: 'POST', body: new FormData( form ), credentials: 'same-origin' } )
			.then( function ( response ) {
				return response.json();
			} )
			.then( function ( json ) {
				if ( ! json || ! json.success || ! json.data || ! json.data.html ) {
					throw new Error( 'pxol' );
				}
				var holder = document.createElement( 'div' );
				holder.innerHTML = json.data.html;
				var fresh = holder.querySelector( '.pxol-security-checks' );
				if ( ! fresh ) {
					throw new Error( 'pxol' );
				}
				var details = fresh.querySelector( '.pxol-checks-body details' );
				if ( details && open ) {
					details.open = true;
				}
				card.replaceWith( fresh );
			} )
			.catch( function () {
				HTMLFormElement.prototype.submit.call( form ); // Fall back to the normal form (its button is named "submit").
			} );
	} );

	// Ray ID lookups in a pop-up on Cloudflare activity, with the arrows (or
	// arrow keys) stepping through the "Latest" list. Without JavaScript the
	// form and links reload the page with the result instead.
	var rayDialog = document.querySelector( '.pxol-ray-dialog' );
	var rayForm = document.querySelector( '.pxol-ray-form' );
	if ( rayDialog && rayForm && rayDialog.showModal && window.fetch && strings.ajaxUrl ) {
		var rayBody = rayDialog.querySelector( '.pxol-ray-dialog-body' );
		var rayNav = rayDialog.querySelector( '.pxol-ray-dialog-nav' );
		var rayPrev = rayDialog.querySelector( '.pxol-ray-prev' );
		var rayNext = rayDialog.querySelector( '.pxol-ray-next' );
		var rayPosition = rayDialog.querySelector( '.pxol-ray-position' );
		var rayCache = {};
		var rayList = [];
		var rayIndex = 0;
		var rayWanted = '';

		var fetchRay = function ( ray ) {
			if ( ! rayCache[ ray ] ) {
				var data = new FormData();
				data.set( 'action', 'pxol_lookup_ray' );
				data.set( '_pxol_nonce', rayForm.getAttribute( 'data-pxol-nonce' ) );
				data.set( 'ray', ray );
				rayCache[ ray ] = window.fetch( strings.ajaxUrl, { method: 'POST', body: data, credentials: 'same-origin' } )
					.then( function ( response ) {
						return response.json();
					} )
					.then( function ( json ) {
						if ( ! json || ! json.success ) {
							throw new Error( 'pxol' );
						}
						return json.data.html;
					} )
					.catch( function ( error ) {
						delete rayCache[ ray ];
						throw error;
					} );
			}
			return rayCache[ ray ];
		};

		var showRay = function ( ray ) {
			rayWanted = ray;
			rayBody.innerHTML = '<p class="pxol-ray-loading"><span class="spinner is-active"></span> ' + ( strings.rayLoading || '' ) + '</p>';
			if ( rayList.length > 1 ) {
				rayNav.hidden = false;
				rayPosition.textContent = ( strings.rayPosition || '%1$s / %2$s' ).replace( '%1$s', rayIndex + 1 ).replace( '%2$s', rayList.length );
				rayPrev.disabled = rayIndex < 1;
				rayNext.disabled = rayIndex >= rayList.length - 1;
			} else {
				rayNav.hidden = true;
			}
			if ( ! rayDialog.open ) {
				rayDialog.showModal();
			}
			fetchRay( ray ).then( function ( html ) {
				if ( rayWanted === ray ) {
					rayBody.innerHTML = html;
				}
			} ).catch( function () {
				if ( rayWanted === ray ) {
					rayBody.innerHTML = '<div class="notice notice-error inline"><p>' + ( strings.rayFailed || '' ) + '</p></div>';
				}
			} );
			// Look the next one up while this one is read.
			if ( rayList.length > 1 && rayIndex < rayList.length - 1 ) {
				fetchRay( rayList[ rayIndex + 1 ] ).catch( function () {} );
			}
		};

		var step = function ( by ) {
			var to = rayIndex + by;
			if ( rayList.length > 1 && to >= 0 && to < rayList.length ) {
				rayIndex = to;
				showRay( rayList[ rayIndex ] );
			}
		};

		rayForm.addEventListener( 'submit', function ( event ) {
			var ray = rayForm.elements.ray.value.trim();
			if ( '' === ray ) {
				return;
			}
			event.preventDefault();
			rayList = [ ray ];
			rayIndex = 0;
			showRay( ray );
		} );

		document.addEventListener( 'click', function ( event ) {
			var link = event.target.closest( '.pxol-ray-link' );
			if ( ! link || event.ctrlKey || event.metaKey || event.shiftKey ) {
				return;
			}
			event.preventDefault();
			// Every Ray ID in the list, repeats folded into a row included.
			rayList = [];
			rayIndex = 0;
			document.querySelectorAll( '.pxol-ray-link' ).forEach( function ( el ) {
				// Only rows that match the Latest filters, in their shown order.
				var row = el.closest( 'tr[data-time]' );
				if ( row && ! row.classList.contains( 'is-match' ) ) {
					return;
				}
				if ( el === link ) {
					rayIndex = rayList.length;
				}
				( el.getAttribute( 'data-pxol-rays' ) || el.getAttribute( 'data-pxol-ray' ) ).split( ' ' ).forEach( function ( ray ) {
					if ( ray ) {
						rayList.push( ray );
					}
				} );
			} );
			showRay( rayList[ rayIndex ] );
		} );

		rayPrev.addEventListener( 'click', function () {
			step( -1 );
		} );
		rayNext.addEventListener( 'click', function () {
			step( 1 );
		} );
		rayDialog.querySelector( '.pxol-ray-close' ).addEventListener( 'click', function () {
			rayDialog.close();
		} );
		rayDialog.addEventListener( 'keydown', function ( event ) {
			if ( 'ArrowLeft' === event.key ) {
				step( -1 );
			} else if ( 'ArrowRight' === event.key ) {
				step( 1 );
			}
		} );
		// A click on the backdrop (outside the box) closes it.
		rayDialog.addEventListener( 'click', function ( event ) {
			if ( event.target === rayDialog ) {
				rayDialog.close();
			}
		} );
	}

	// Scrolling tables (Admin\ScrollTable): show the expand buttons, size the
	// box to its header row, and expand a table to fill the window. Expanding
	// moves the section into a modal <dialog> (the rest of the page is inert,
	// Escape closes it) and puts it back where it was on closing.
	var tableDialog = null;
	var setExpanded = function ( button, expanded ) {
		var section = document.getElementById( button.getAttribute( 'aria-controls' ) );
		button.setAttribute( 'aria-expanded', expanded ? 'true' : 'false' );
		button.querySelector( '.screen-reader-text' ).textContent = button.getAttribute( expanded ? 'data-pxol-collapse' : 'data-pxol-expand' );
		button.querySelector( '.dashicons' ).className = 'dashicons ' + ( expanded ? 'dashicons-editor-contract' : 'dashicons-editor-expand' );
		section.classList.toggle( 'is-expanded', expanded );
		document.body.classList.toggle( 'pxol-table-full', expanded );
		if ( expanded ) {
			var placeholder = document.createElement( 'div' );
			placeholder.className = 'pxol-scroll-placeholder';
			section.parentNode.insertBefore( placeholder, section );
			tableDialog = document.createElement( 'dialog' );
			tableDialog.className = 'pxol-table-dialog';
			tableDialog.setAttribute( 'aria-labelledby', section.querySelector( '.pxol-scroll-head [id]' ).id );
			tableDialog.appendChild( section );
			document.body.appendChild( tableDialog );
			tableDialog.addEventListener( 'close', function () {
				if ( 'true' === button.getAttribute( 'aria-expanded' ) ) {
					setExpanded( button, false );
				}
			} );
			tableDialog.showModal();
			button.focus();
		} else if ( tableDialog ) {
			var dialog = tableDialog;
			var back = document.querySelector( '.pxol-scroll-placeholder' );
			tableDialog = null;
			back.parentNode.replaceChild( section, back );
			if ( dialog.open ) {
				dialog.close();
			}
			dialog.remove();
			button.focus();
		}
	};
	document.querySelectorAll( '.pxol-scroll' ).forEach( function ( box ) {
		var head = box.querySelector( 'thead' );
		if ( head ) {
			box.style.setProperty( '--pxol-head', head.offsetHeight + 'px' );
		}
	} );
	document.querySelectorAll( '.pxol-expand' ).forEach( function ( button ) {
		if ( ! window.HTMLDialogElement ) {
			return;
		}
		button.hidden = false;
		button.addEventListener( 'click', function () {
			setExpanded( button, 'true' !== button.getAttribute( 'aria-expanded' ) );
		} );
	} );

	// "Latest" on Cloudflare activity (Admin\LatestTable): sort, filter and
	// page the rows in place. Every row is in the page; without JavaScript the
	// page links reload with ?latest=N instead.
	var latest = document.querySelector( '.pxol-latest' );
	if ( latest ) {
		var latestBody = latest.tBodies[ 0 ];
		var latestRows = Array.prototype.slice.call( latestBody.querySelectorAll( 'tr[data-time]' ) );
		var latestNone = latestBody.querySelector( '.pxol-latest-none' );
		var latestTools = document.querySelector( '.pxol-latest-tools' );
		var latestPager = document.querySelector( '.pxol-pager' );
		var latestCount = document.querySelector( '.pxol-latest-count' );
		var latestBox = document.querySelector( '.pxol-latest-box' );
		var perPage = parseInt( latest.getAttribute( 'data-pxol-per-page' ), 10 ) || 25;
		var sortKey = 'time';
		var sortDir = -1;
		var latestPage = 1;
		var format = function ( text, values ) {
			values.forEach( function ( value, i ) {
				text = text.replace( '%' + ( i + 1 ) + '$s', value ).replace( '%s', value );
			} );
			return text;
		};
		// The same page numbers as LatestTable::pages(): 1 2 … 7 8 9 … 15 16.
		var pageList = function ( current, total ) {
			var show = [ 1, 2, current - 1, current, current + 1, total - 1, total ].filter( function ( n, i, all ) {
				return n >= 1 && n <= total && all.indexOf( n ) === i;
			} ).sort( function ( a, b ) {
				return a - b;
			} );
			var out = [];
			show.forEach( function ( n, i ) {
				if ( i > 0 && n > show[ i - 1 ] + 1 ) {
					out.push( null );
				}
				out.push( n );
			} );
			return out;
		};
		// The same rules as EventFilter::matches().
		var latestFilters = Array.prototype.slice.call( latestTools.querySelectorAll( '[data-pxol-filter]' ) );
		var matches = function ( row ) {
			return latestFilters.every( function ( field ) {
				var name = field.getAttribute( 'data-pxol-filter' );
				var value = field.value.trim();
				if ( ! value ) {
					return true;
				}
				if ( 'since' === name ) {
					return parseInt( row.getAttribute( 'data-time' ), 10 ) >= Date.now() / 1000 - parseInt( value, 10 );
				}
				if ( 'request' === name ) {
					return -1 !== row.getAttribute( 'data-request' ).toLowerCase().indexOf( value.toLowerCase() );
				}
				return row.getAttribute( 'data-' + name ) === value;
			} );
		};
		// Keep the address in step, so a reload or a shared link shows the same rows.
		var latestUrl = function () {
			if ( ! window.history.replaceState ) {
				return;
			}
			var url = new URL( window.location.href );
			latestFilters.forEach( function ( field ) {
				url.searchParams.delete( field.name );
				if ( field.value.trim() ) {
					url.searchParams.set( field.name, field.value.trim() );
				}
			} );
			url.searchParams.delete( 'latest' );
			if ( latestPage > 1 ) {
				url.searchParams.set( 'latest', latestPage );
			}
			window.history.replaceState( null, '', url );
		};
		var pageButton = function ( label, page, current ) {
			var button = document.createElement( 'button' );
			button.type = 'button';
			button.className = 'button' + ( current ? ' button-primary' : '' );
			button.textContent = label;
			button.setAttribute( 'data-pxol-page', page );
			if ( current ) {
				button.setAttribute( 'aria-current', 'page' );
			}
			return button;
		};
		var drawLatest = function ( focusPage ) {
			var list = latestRows.filter( matches );
			list.sort( function ( a, b ) {
				var x = a.getAttribute( 'data-' + sortKey );
				var y = b.getAttribute( 'data-' + sortKey );
				if ( 'time' === sortKey ) {
					return sortDir * ( parseInt( x, 10 ) - parseInt( y, 10 ) );
				}
				return sortDir * x.localeCompare( y, undefined, { numeric: true, sensitivity: 'base' } ) || parseInt( b.getAttribute( 'data-time' ), 10 ) - parseInt( a.getAttribute( 'data-time' ), 10 );
			} );
			var pages = Math.max( 1, Math.ceil( list.length / perPage ) );
			latestPage = Math.min( Math.max( 1, latestPage ), pages );
			latestRows.forEach( function ( row ) {
				row.hidden = true;
				row.classList.remove( 'is-match' );
			} );
			list.forEach( function ( row, i ) {
				latestBody.insertBefore( row, latestNone );
				row.classList.add( 'is-match' );
				if ( Math.floor( i / perPage ) + 1 === latestPage ) {
					row.hidden = false;
					row.classList.toggle( 'alternate', 0 === i % 2 );
				}
			} );
			latestNone.hidden = list.length > 0;
			latestCount.textContent = list.length
				? format( strings.latestCount || '%1$s–%2$s of %3$s', [ ( latestPage - 1 ) * perPage + 1, Math.min( latestPage * perPage, list.length ), list.length ] )
				: format( strings.latestNone || '%s', [ latestRows.length ] );
			latestPager.innerHTML = '';
			latestPager.hidden = pages < 2;
			var first = pageButton( strings.first || 'First', 1, false );
			first.disabled = 1 === latestPage;
			latestPager.appendChild( first );
			pageList( latestPage, pages ).forEach( function ( n ) {
				if ( null === n ) {
					var gap = document.createElement( 'span' );
					gap.className = 'pxol-page-gap';
					gap.setAttribute( 'aria-hidden', 'true' );
					gap.textContent = '…';
					latestPager.appendChild( gap );
				} else {
					latestPager.appendChild( pageButton( String( n ), n, n === latestPage ) );
				}
			} );
			var last = pageButton( strings.last || 'Last', pages, false );
			last.disabled = pages === latestPage;
			latestPager.appendChild( last );
			latest.querySelectorAll( 'th[data-pxol-sort]' ).forEach( function ( th ) {
				var on = th.getAttribute( 'data-pxol-sort' ) === sortKey;
				th.setAttribute( 'aria-sort', on ? ( sortDir > 0 ? 'ascending' : 'descending' ) : 'none' );
				th.querySelector( '.dashicons' ).className = 'dashicons ' + ( on ? ( sortDir > 0 ? 'dashicons-arrow-up' : 'dashicons-arrow-down' ) : 'dashicons-sort' );
			} );
			if ( focusPage ) {
				var again = latestPager.querySelector( '[aria-current="page"]' );
				if ( again ) {
					again.focus();
				}
			}
		};

		// Start on the page the server showed.
		var latestStart = latestPager.querySelector( '[aria-current="page"]' );
		latestPage = latestStart ? parseInt( latestStart.getAttribute( 'data-pxol-page' ), 10 ) || 1 : 1;
		latestTools.hidden = false;
		latest.querySelectorAll( 'th[data-pxol-sort]' ).forEach( function ( th ) {
			var button = document.createElement( 'button' );
			button.type = 'button';
			button.className = 'pxol-sort';
			button.textContent = th.textContent;
			var icon = document.createElement( 'span' );
			icon.className = 'dashicons dashicons-sort';
			icon.setAttribute( 'aria-hidden', 'true' );
			button.appendChild( icon );
			th.textContent = '';
			th.appendChild( button );
			button.addEventListener( 'click', function () {
				var key = th.getAttribute( 'data-pxol-sort' );
				sortDir = key === sortKey ? -sortDir : ( 'time' === key ? -1 : 1 );
				sortKey = key;
				latestPage = 1;
				drawLatest( false );
			} );
		} );
		var filterLatest = function () {
			latestPage = 1;
			drawLatest( false );
			latestUrl();
		};
		latestTools.addEventListener( 'input', filterLatest );
		latestTools.querySelector( '.pxol-latest-clear' ).addEventListener( 'click', function () {
			latestFilters.forEach( function ( field ) {
				field.value = '';
			} );
			filterLatest();
		} );
		// Countries, features, rules, paths and kinds link here with their own filter.
		document.addEventListener( 'click', function ( event ) {
			var link = event.target.closest( '.pxol-show-latest' );
			if ( ! link || event.ctrlKey || event.metaKey || event.shiftKey ) {
				return;
			}
			event.preventDefault();
			var wanted = new URL( link.href ).searchParams;
			latestFilters.forEach( function ( field ) {
				field.value = wanted.get( field.name ) || '';
			} );
			filterLatest();
			if ( tableDialog ) {
				tableDialog.close();
			}
			var popover = link.closest( '[popover]' );
			if ( popover && popover.hidePopover ) {
				popover.hidePopover();
			}
			var heading = document.getElementById( 'pxol-latest' );
			// After the dialog has closed and handed focus back.
			window.setTimeout( function () {
				heading.focus( { preventScroll: true } );
				heading.scrollIntoView();
			}, 0 );
		} );
		latestPager.addEventListener( 'click', function ( event ) {
			var button = event.target.closest( '[data-pxol-page]' );
			if ( ! button || button.disabled ) {
				return;
			}
			latestPage = parseInt( button.getAttribute( 'data-pxol-page' ), 10 );
			drawLatest( true );
			latestBox.scrollTop = 0;
			latestUrl();
		} );
		drawLatest( false );
	}

	// Import review: "Select all" ticks every group that can be imported.
	var selectAll = document.querySelector( '.pxol-select-all' );
	if ( selectAll ) {
		selectAll.hidden = false;
		selectAll.addEventListener( 'click', function () {
			document.querySelectorAll( '.pxol-import-form input[name="pxol_import_groups[]"]:not(:disabled)' ).forEach( function ( box ) {
				box.checked = true;
			} );
		} );
	}
}() );
