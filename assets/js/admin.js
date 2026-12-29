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

	// Security checks and notable events: hide or show one without reloading the page (the form still works without JavaScript).
	document.addEventListener( 'submit', function ( event ) {
		var form = event.target;
		var card = form.closest( '.pxol-security-checks, .pxol-notable' );
		if ( ! card || ! form.elements.action || ! /^pxol_(check|event)_visibility$/.test( form.elements.action.value ) || ! window.fetch || ! strings.ajaxUrl ) {
			return;
		}
		event.preventDefault();
		var folded = card.querySelector( '[data-pxol-hidden]' );
		var open = folded ? folded.open : false;
		card.querySelectorAll( 'form input[type="submit"]' ).forEach( function ( button ) {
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
				var fresh = holder.firstElementChild;
				if ( ! fresh ) {
					throw new Error( 'pxol' );
				}
				var details = fresh.querySelector( '[data-pxol-hidden]' );
				if ( details && open ) {
					details.open = true;
				}
				card.replaceWith( fresh );
				var heading = fresh.querySelector( 'h2' );
				if ( heading ) {
					heading.tabIndex = -1;
					heading.focus( { preventScroll: true } );
				}
			} )
			.catch( function () {
				HTMLFormElement.prototype.submit.call( form ); // Fall back to the normal form (its button is named "submit").
			} );
	} );

	// Notable events: read the rule from Cloudflare when an event is opened ("toggle" does not bubble, so capture it).
	document.addEventListener( 'toggle', function ( event ) {
		var row = event.target;
		var box = row.open && row.matches && row.matches( '.pxol-event' ) ? row.querySelector( '.pxol-live-rule' ) : null;
		var link = box ? box.querySelector( ':scope > a' ) : null;
		if ( ! link || ! window.fetch || ! strings.ajaxUrl ) {
			return;
		}
		var data = new FormData();
		data.set( 'action', 'pxol_event_rule' );
		data.set( '_pxol_nonce', row.closest( '.pxol-notable' ).getAttribute( 'data-pxol-nonce' ) );
		data.set( 'pxol_event', row.getAttribute( 'data-pxol-event' ) );
		box.innerHTML = '<p class="pxol-ray-loading"><span class="spinner is-active"></span> ' + ( strings.rayLoading || '' ) + '</p>';
		window.fetch( strings.ajaxUrl, { method: 'POST', body: data, credentials: 'same-origin' } )
			.then( function ( response ) {
				return response.json();
			} )
			.then( function ( json ) {
				if ( ! json || ! json.success ) {
					throw new Error( 'pxol' );
				}
				box.innerHTML = json.data.html;
			} )
			.catch( function () {
				box.replaceChildren( link ); // The link reloads the page with the rule.
			} );
	}, true );

	// Ray ID lookups in a pop-up on the Activity tab, with the arrows (or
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

	var format = function ( text, values ) {
		values.forEach( function ( value, i ) {
			text = text.replace( '%' + ( i + 1 ) + '$s', function () {
				return value;
			} ).replace( '%s', function () {
				return value;
			} );
		} );
		return text;
	};

	// Tell screen readers something short, once typing pauses.
	var sayBox = null;
	var sayTimer = 0;
	var say = function ( text ) {
		if ( ! sayBox ) {
			sayBox = document.createElement( 'div' );
			sayBox.className = 'screen-reader-text';
			sayBox.setAttribute( 'role', 'status' );
			document.body.appendChild( sayBox );
		}
		window.clearTimeout( sayTimer );
		sayTimer = window.setTimeout( function () {
			sayBox.textContent = text;
		}, 300 );
	};

	// A select turned into a box to type in: an ARIA combobox that keeps the
	// select as its value. Groups stay headings in the list. With
	// data-pxol-typed, any text can be chosen as "Contains ...".
	var comboBox = function ( select ) {
		var id = select.id;
		var typedField = select.getAttribute( 'data-pxol-typed' );
		var active = -1;
		var shown = []; // Options in the list, and the elements that show them.
		var items = [];
		var typed = false;
		var extra = null; // The option added last by pxolSet().
		var label = document.querySelector( 'label[for="' + id + '"]' );
		var box = document.createElement( 'div' );
		var input = document.createElement( 'input' );
		var list = document.createElement( 'div' );
		var chosen = function () {
			return select.options[ Math.max( 0, select.selectedIndex ) ];
		};
		box.className = 'pxol-combo';
		list.className = 'pxol-combo-list';
		list.id = id + '-list';
		list.hidden = true;
		list.setAttribute( 'role', 'listbox' );
		label.id = id + '-label';
		list.setAttribute( 'aria-labelledby', label.id );
		input.type = 'text';
		input.id = id + '-combo';
		input.spellcheck = false;
		[ [ 'role', 'combobox' ], [ 'autocomplete', 'off' ], [ 'autocapitalize', 'none' ], [ 'aria-autocomplete', 'list' ], [ 'aria-expanded', 'false' ], [ 'aria-controls', list.id ] ].forEach( function ( pair ) {
			input.setAttribute( pair[ 0 ], pair[ 1 ] );
		} );
		label.htmlFor = input.id;
		select.hidden = true;
		select.parentNode.insertBefore( box, select );
		box.appendChild( input );
		box.appendChild( list );
		box.appendChild( select );

		var setActive = function ( to ) {
			active = to;
			items.forEach( function ( item, i ) {
				item.classList.toggle( 'is-active', i === active );
			} );
			if ( active < 0 ) {
				input.removeAttribute( 'aria-activedescendant' );
				return;
			}
			var item = items[ active ];
			input.setAttribute( 'aria-activedescendant', item.id );
			// Scroll the list only, never the page.
			if ( item.offsetTop < list.scrollTop ) {
				list.scrollTop = item.offsetTop;
			} else if ( item.offsetTop + item.offsetHeight > list.scrollTop + list.clientHeight ) {
				list.scrollTop = item.offsetTop + item.offsetHeight - list.clientHeight;
			}
		};
		var close = function () {
			list.hidden = true;
			input.setAttribute( 'aria-expanded', 'false' );
			setActive( -1 );
		};
		var open = function () {
			var text = typed ? input.value.trim() : '';
			var find = text.toLowerCase();
			var group = null;
			var parent = list;
			items = [];
			list.textContent = '';
			shown = Array.prototype.filter.call( select.options, function ( option ) {
				return ! find || ( option.value && -1 !== option.text.toLowerCase().indexOf( find ) );
			} );
			if ( find && typedField ) {
				shown.unshift( new Option( format( strings.contains || '%s', [ text ] ), typedField + ':' + text ) );
			}
			shown.forEach( function ( option, i ) {
				var from = option.parentNode && 'OPTGROUP' === option.parentNode.tagName ? option.parentNode : null;
				if ( ! from ) {
					parent = list;
				} else if ( from !== group ) {
					var head = document.createElement( 'div' );
					head.id = id + '-g' + i;
					head.className = 'pxol-combo-group';
					head.setAttribute( 'role', 'presentation' );
					head.textContent = from.label;
					parent = document.createElement( 'div' );
					parent.setAttribute( 'role', 'group' );
					parent.setAttribute( 'aria-labelledby', head.id );
					parent.appendChild( head );
					list.appendChild( parent );
				}
				group = from;
				var item = document.createElement( 'div' );
				item.id = id + '-o' + i;
				item.setAttribute( 'role', 'option' );
				item.setAttribute( 'aria-selected', option === chosen() ? 'true' : 'false' );
				item.textContent = option.text;
				parent.appendChild( item );
				items.push( item );
			} );
			if ( ! shown.length ) {
				var none = document.createElement( 'div' );
				none.className = 'pxol-combo-none';
				none.setAttribute( 'role', 'presentation' );
				none.textContent = strings.noOptions || '';
				list.appendChild( none );
			}
			list.hidden = false;
			list.scrollTop = 0;
			input.setAttribute( 'aria-expanded', 'true' );
			setActive( -1 );
			if ( typed ) {
				say( 1 === shown.length ? strings.oneOption || '' : ( shown.length ? format( strings.options || '%s', [ shown.length ] ) : strings.noOptions || '' ) );
			}
		};
		var sync = function () {
			typed = false;
			input.value = chosen().value ? chosen().text : '';
			input.placeholder = select.options[ 0 ].text;
			close();
		};
		var choose = function ( option ) {
			var changed = option.value !== chosen().value;
			select.pxolSet( option.value, option.text );
			sync();
			if ( changed ) {
				select.dispatchEvent( new Event( 'change', { bubbles: true } ) );
			}
		};
		// Choose a value, adding it when the list has none like it.
		select.pxolSet = function ( value, text ) {
			select.value = value;
			if ( select.value !== value ) {
				if ( extra ) {
					extra.remove();
				}
				extra = new Option( text, value );
				select.appendChild( extra );
				select.value = value;
			}
			sync();
		};

		input.addEventListener( 'focus', function () {
			input.select();
		} );
		input.addEventListener( 'click', open );
		input.addEventListener( 'input', function () {
			typed = true;
			open();
		} );
		input.addEventListener( 'keydown', function ( event ) {
			if ( event.isComposing || event.ctrlKey || event.metaKey ) {
				return;
			}
			if ( 'ArrowDown' === event.key || 'ArrowUp' === event.key ) {
				var down = 'ArrowDown' === event.key;
				event.preventDefault();
				if ( list.hidden ) {
					open();
					if ( shown.length && ! event.altKey ) {
						var now = shown.indexOf( chosen() );
						setActive( now > -1 ? now : ( down ? 0 : shown.length - 1 ) );
					}
				} else if ( event.altKey && ! down ) {
					close();
				} else if ( shown.length ) {
					setActive( down ? ( active + 1 ) % shown.length : ( active < 1 ? shown.length : active ) - 1 );
				}
			} else if ( 'Enter' === event.key ) {
				event.preventDefault();
				if ( active > -1 ) {
					choose( shown[ active ] );
				} else if ( typed && ! input.value.trim() ) {
					choose( select.options[ 0 ] );
				} else if ( typed && shown.length && ( typedField || 1 === shown.length ) ) {
					choose( shown[ 0 ] );
				}
			} else if ( 'Escape' === event.key && ( ! list.hidden || typed ) ) {
				event.preventDefault();
				sync();
				input.select();
			}
		} );
		list.addEventListener( 'mousedown', function ( event ) {
			event.preventDefault(); // Keep focus in the box.
		} );
		list.addEventListener( 'click', function ( event ) {
			var item = event.target.closest( '[role="option"]' );
			if ( item ) {
				choose( shown[ items.indexOf( item ) ] );
			}
		} );
		input.addEventListener( 'blur', function () {
			var text = input.value.trim().toLowerCase();
			var same = Array.prototype.filter.call( select.options, function ( option ) {
				return option.text.toLowerCase() === text;
			} )[ 0 ];
			if ( typed && ( ! text || same ) ) {
				choose( same || select.options[ 0 ] ); // Emptied, or typed in full.
			} else {
				sync();
			}
		} );
		sync();
	};

	// "Latest" on the Activity tab (Admin\LatestTable): sort, filter, sum up
	// and page the rows in place. Every row is in the page; without
	// JavaScript the page links and chips reload it instead. Runs again for the
	// section a refresh brings in; "state" keeps the order, page and open filters.
	var startLatest = function ( state ) {
		var latest = document.querySelector( '.pxol-latest' );
		if ( ! latest ) {
			return;
		}
		var latestBody = latest.tBodies[ 0 ];
		var latestRows = Array.prototype.slice.call( latestBody.querySelectorAll( 'tr[data-time]' ) );
		var latestNone = latestBody.querySelector( '.pxol-latest-none' );
		var latestRow = document.getElementById( 'pxol-latest-filters' );
		var latestButton = document.querySelector( '.pxol-filters-button' );
		var latestChips = document.querySelector( '.pxol-chips' );
		var latestSummary = document.querySelector( '.pxol-latest-summary' );
		var latestPager = document.querySelector( '.pxol-pager' );
		var latestCount = document.querySelector( '.pxol-latest-count' );
		var perPage = parseInt( latest.getAttribute( 'data-pxol-per-page' ), 10 ) || 25;
		var collator = new Intl.Collator( undefined, { numeric: true, sensitivity: 'base' } );
		var sortKey = state ? state.sortKey : 'time';
		var sortDir = state ? state.sortDir : -1;
		var latestPage = 1;
		// The values of the filters, one hidden field each (they belong to the CSV form), and the boxes that set them.
		var latestFields = {};
		document.querySelectorAll( '[data-pxol-filter]' ).forEach( function ( field ) {
			latestFields[ field.getAttribute( 'data-pxol-filter' ) ] = field;
		} );
		var latestSelects = Array.prototype.slice.call( latestRow.querySelectorAll( 'select[data-pxol-fields]' ) );
		var selectFor = function ( name ) {
			return latestSelects.filter( function ( select ) {
				return -1 !== select.getAttribute( 'data-pxol-fields' ).split( ' ' ).indexOf( name );
			} )[ 0 ];
		};
		// The words for a value, from the option that has it.
		var words = function ( name, value ) {
			if ( 'repeats' === name ) {
				return latestRows.length ? latestRows[ 0 ].getAttribute( 'data-request' ) : '';
			}
			var wanted = name + ':' + value;
			var option = Array.prototype.filter.call( selectFor( name ).options, function ( one ) {
				return one.value === wanted;
			} )[ 0 ];
			return option && 'request' !== name ? option.text : value;
		};
		var filtersOn = function () {
			return Object.keys( latestFields ).filter( function ( name ) {
				return '' !== latestFields[ name ].value;
			} );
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
		var matches = function ( row ) {
			return filtersOn().every( function ( name ) {
				var value = latestFields[ name ].value;
				if ( 'when' === name ) {
					return /^\d+$/.test( value )
						? parseInt( row.getAttribute( 'data-time' ), 10 ) >= Date.now() / 1000 - parseInt( value, 10 )
						: 0 === row.getAttribute( 'data-hour' ).indexOf( value );
				}
				if ( 'repeats' === name ) {
					return true; // Only its rows are in the page.
				}
				if ( 'request' === name ) {
					return -1 !== row.getAttribute( 'data-request' ).toLowerCase().indexOf( value.toLowerCase() );
				}
				return row.getAttribute( 'data-' + name ) === value;
			} );
		};
		// Keep the address in step, so a reload or a shared link shows the same rows.
		var latestUrl = function () {
			var url = new URL( window.location.href );
			Object.keys( latestFields ).forEach( function ( name ) {
				var field = latestFields[ name ];
				url.searchParams.delete( field.name );
				if ( field.value ) {
					url.searchParams.set( field.name, field.value );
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
		var drawChips = function () {
			var on = filtersOn();
			var list = latestChips.querySelector( 'ul' );
			list.textContent = '';
			latestChips.hidden = ! on.length;
			on.forEach( function ( name ) {
				var text = latestFields[ name ].getAttribute( 'data-pxol-name' ) + ': ';
				var value = words( name, latestFields[ name ].value );
				var chip = document.createElement( 'li' );
				var span = document.createElement( 'span' );
				var strong = document.createElement( 'strong' );
				var remove = document.createElement( 'button' );
				chip.className = 'pxol-chip';
				strong.textContent = value;
				span.textContent = text;
				span.appendChild( strong );
				remove.type = 'button';
				remove.setAttribute( 'data-pxol-remove', name );
				remove.setAttribute( 'aria-label', format( strings.removeFilter || '%s', [ text + value ] ) );
				remove.innerHTML = '<span class="dashicons dashicons-no-alt" aria-hidden="true"></span>';
				chip.appendChild( span );
				chip.appendChild( remove );
				list.appendChild( chip );
			} );
			latestButton.lastChild.textContent = ' ' + ( strings.filters || 'Filters' ) + ( on.length ? ' (' + on.length + ')' : '' );
		};
		// The filtered requests over time, in columns of a round length.
		var drawChart = function ( list ) {
			var times = [];
			list.forEach( function ( row ) {
				var newest = parseInt( row.getAttribute( 'data-time' ), 10 );
				var challenged = 'challenged' === row.getAttribute( 'data-action' );
				( row.getAttribute( 'data-before' ) || '0' ).split( ' ' ).forEach( function ( before ) {
					times.push( [ newest - parseInt( before, 10 ), challenged ? 1 : 0 ] );
				} );
			} );
			if ( times.length < 2 ) {
				return null;
			}
			var from = Infinity;
			var to = 0;
			times.forEach( function ( time ) {
				from = Math.min( from, time[ 0 ] );
				to = Math.max( to, time[ 0 ] );
			} );
			var steps = strings.chartSteps || [ [ 86400, '' ] ];
			var step = steps.filter( function ( one ) {
				return ( to - from ) / one[ 0 ] < 45;
			} )[ 0 ] || steps[ steps.length - 1 ];
			var offset = parseInt( strings.utcOffset, 10 ) || 0; // Days start at midnight here.
			var start = Math.floor( ( from + offset ) / step[ 0 ] ) * step[ 0 ] - offset;
			var columns = [];
			for ( var at = start; at <= to || columns.length < 8; at += step[ 0 ] ) {
				columns.push( [ 0, 0 ] );
			}
			var totals = [ 0, 0 ];
			times.forEach( function ( time ) {
				columns[ Math.floor( ( time[ 0 ] - start ) / step[ 0 ] ) ][ time[ 1 ] ]++;
				totals[ time[ 1 ] ]++;
			} );
			var most = Math.max.apply( null, columns.map( function ( column ) {
				return column[ 0 ] + column[ 1 ];
			} ) );
			// A round number at or above the most, as ColumnChart::scale().
			var size = Math.pow( 10, Math.floor( Math.log10( most ) ) );
			var top = most <= 4 ? 4 : [ 1, 2, 5, 10 ].filter( function ( n ) {
				return most <= n * size;
			} )[ 0 ] * size;
			var clock = function ( seconds, options ) {
				var date = new Date( seconds * 1000 );
				try {
					return new Intl.DateTimeFormat( strings.locale, Object.assign( { timeZone: strings.timeZone }, options ) ).format( date );
				} catch ( error ) { // A locale or time zone this browser does not know.
					return new Intl.DateTimeFormat( undefined, options ).format( date );
				}
			};
			var day = { weekday: 'short', day: 'numeric', month: 'short' };
			var hour = { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' };
			var second = step[ 0 ] < 60 ? { second: '2-digit' } : {};
			var full = step[ 0 ] < 86400 ? Object.assign( {}, day, hour, second ) : day;
			var short = step[ 0 ] < 86400 && to - from < 86400 ? Object.assign( {}, hour, second ) : { day: 'numeric', month: 'short' };
			var element = function ( tag, name, text ) {
				var el = document.createElement( tag );
				el.className = name;
				if ( undefined !== text ) {
					el.textContent = text;
				}
				return el;
			};
			var names = [ strings.blocked || '', strings.challenged || '' ];
			var colors = [ 'pxol-s1', 'pxol-s3' ];
			var number = new Intl.NumberFormat( strings.locale && /^[a-z]{2,3}(-[A-Za-z]{2,4})?$/.test( strings.locale ) ? strings.locale : undefined );
			var figure = element( 'figure', 'pxol-chart' );
			figure.appendChild( element( 'figcaption', 'pxol-chart-title', strings.chart ) );
			var legend = element( 'ul', 'pxol-chart-legend' );
			[ 0, 1 ].forEach( function ( i ) {
				if ( ! totals[ i ] ) {
					return;
				}
				var item = document.createElement( 'li' );
				var swatch = element( 'span', 'pxol-chart-swatch ' + colors[ i ] );
				swatch.setAttribute( 'aria-hidden', 'true' );
				item.appendChild( swatch );
				item.appendChild( document.createTextNode( names[ i ] + ' ' ) );
				item.appendChild( element( 'strong', '', number.format( totals[ i ] ) ) );
				legend.appendChild( item );
			} );
			figure.appendChild( legend );
			// The table below has every request; this says what the chart shows.
			figure.appendChild( element( 'p', 'screen-reader-text', format( strings.chartAbout || '', [ number.format( times.length ), clock( from, Object.assign( {}, day, hour ) ), clock( to, Object.assign( {}, day, hour ) ), number.format( most ), step[ 1 ] ] ) ) );
			var plot = element( 'div', 'pxol-chart-plot' );
			plot.setAttribute( 'aria-hidden', 'true' );
			var axis = element( 'div', 'pxol-chart-axis' );
			[ top, top / 2, 0 ].forEach( function ( n ) {
				axis.appendChild( element( 'span', '', number.format( n ) ) );
			} );
			var cols = element( 'div', 'pxol-chart-cols' );
			var zone = Math.max( 1, Math.ceil( columns.length / 8 ) );
			var every = Math.ceil( columns.length / 4 );
			columns.forEach( function ( column, i ) {
				var col = element( 'div', 'pxol-chart-col' + ( i < zone ? ' is-first' : ( i >= columns.length - zone ? ' is-last' : '' ) ) );
				var stack = element( 'div', 'pxol-chart-stack' );
				var tip = [ clock( start + i * step[ 0 ], full ) ];
				[ 0, 1 ].forEach( function ( k ) {
					if ( totals[ k ] ) {
						tip.push( names[ k ] + ': ' + number.format( column[ k ] ) );
					}
					if ( column[ k ] ) {
						var bar = element( 'span', 'pxol-chart-seg ' + colors[ k ] );
						bar.style.height = 100 * column[ k ] / top + '%';
						stack.appendChild( bar );
					}
				} );
				col.setAttribute( 'data-tip', tip.join( '\n' ) );
				col.appendChild( stack );
				col.appendChild( element( 'span', 'pxol-chart-x', 0 === i % every ? clock( start + i * step[ 0 ], short ) : '' ) );
				cols.appendChild( col );
			} );
			plot.appendChild( axis );
			plot.appendChild( cols );
			figure.appendChild( plot );
			figure.appendChild( element( 'p', 'description', format( strings.chartStep || '', [ step[ 1 ] ] ) ) );
			return figure;
		};
		// What the filtered requests have in common: the biggest few of what is not filtered on yet.
		var drawSummary = function ( list ) {
			var on = filtersOn();
			var total = 0;
			var counts = { ip: {}, path: {}, rule: {}, country: {}, agent: {}, feature: {} };
			list.forEach( function ( row ) {
				var n = parseInt( row.getAttribute( 'data-count' ), 10 );
				total += n;
				Object.keys( counts ).forEach( function ( name ) {
					var value = row.getAttribute( 'data-' + name );
					if ( value ) {
						counts[ name ][ value ] = ( counts[ name ][ value ] || 0 ) + n;
					}
				} );
			} );
			latestSummary.textContent = '';
			latestSummary.hidden = ! on.length || ! total;
			if ( latestSummary.hidden ) {
				return;
			}
			var heading = document.createElement( 'h3' );
			heading.textContent = 1 === total ? strings.aboutOne || '' : format( strings.about || '%s', [ total ] );
			var grid = document.createElement( 'div' );
			grid.className = 'pxol-summary-lists';
			Object.keys( counts ).filter( function ( name ) {
				// What the rows of one group have in common is already on its chip.
				return -1 === on.indexOf( name ) && Object.keys( counts[ name ] ).length && ( -1 === on.indexOf( 'repeats' ) || Object.keys( counts[ name ] ).length > 1 );
			} ).slice( 0, 4 ).forEach( function ( name ) {
				var part = document.createElement( 'div' );
				var title = document.createElement( 'h4' );
				var ul = document.createElement( 'ul' );
				title.textContent = ( strings.summary || {} )[ name ] || name;
				Object.keys( counts[ name ] ).sort( function ( a, b ) {
					return counts[ name ][ b ] - counts[ name ][ a ];
				} ).slice( 0, 4 ).forEach( function ( value ) {
					var li = document.createElement( 'li' );
					var button = document.createElement( 'button' );
					var number = document.createElement( 'span' );
					button.type = 'button';
					button.className = 'button-link';
					button.setAttribute( 'data-pxol-narrow', name );
					button.setAttribute( 'data-pxol-value', value );
					button.textContent = words( name, value );
					number.textContent = counts[ name ][ value ];
					li.style.setProperty( '--pxol-share', 100 * counts[ name ][ value ] / total + '%' );
					li.appendChild( button );
					li.appendChild( number );
					ul.appendChild( li );
				} );
				part.appendChild( title );
				part.appendChild( ul );
				grid.appendChild( part );
			} );
			latestSummary.appendChild( heading );
			var chart = drawChart( list );
			if ( chart ) {
				latestSummary.appendChild( chart );
			}
			latestSummary.appendChild( grid );
		};
		var drawLatest = function ( focusPage ) {
			var list = latestRows.filter( matches );
			list.sort( function ( a, b ) {
				var newest = parseInt( b.getAttribute( 'data-time' ), 10 ) - parseInt( a.getAttribute( 'data-time' ), 10 );
				return 'time' === sortKey ? -sortDir * newest : sortDir * collator.compare( a.getAttribute( 'data-' + sortKey ), b.getAttribute( 'data-' + sortKey ) ) || newest;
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
			drawChips();
			drawSummary( list );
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
				if ( on ) {
					th.setAttribute( 'aria-sort', sortDir > 0 ? 'ascending' : 'descending' );
				} else {
					th.removeAttribute( 'aria-sort' );
				}
				th.querySelector( '.dashicons' ).className = 'dashicons ' + ( on ? ( sortDir > 0 ? 'dashicons-arrow-up' : 'dashicons-arrow-down' ) : 'dashicons-sort' );
			} );
			if ( focusPage ) {
				var again = latestPager.querySelector( '[aria-current="page"]' );
				if ( again ) {
					again.focus();
				}
			}
		};
		// Show each filter's value in its box.
		var syncSelects = function () {
			latestSelects.forEach( function ( select ) {
				var value = '';
				var text = '';
				select.getAttribute( 'data-pxol-fields' ).split( ' ' ).forEach( function ( name ) {
					if ( latestFields[ name ].value ) {
						value = name + ':' + latestFields[ name ].value;
						text = 'request' === name ? format( strings.contains || '%s', [ latestFields[ name ].value ] ) : words( name, latestFields[ name ].value );
					}
				} );
				select.pxolSet( value, text );
			} );
		};
		var filterLatest = function () {
			latestPage = 1;
			drawLatest( false );
			latestUrl();
		};

		// Start on the page the server showed.
		var latestStart = latestPager.querySelector( '[aria-current="page"]' );
		latestPage = state ? state.page : ( latestStart ? parseInt( latestStart.getAttribute( 'data-pxol-page' ), 10 ) || 1 : 1 );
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
		latestSelects.forEach( comboBox );
		syncSelects();
		latestButton.parentNode.hidden = false;
		if ( state && state.open ) {
			latestRow.hidden = false;
			latestButton.setAttribute( 'aria-expanded', 'true' );
		}
		latestButton.addEventListener( 'click', function () {
			latestRow.hidden = ! latestRow.hidden;
			latestButton.setAttribute( 'aria-expanded', latestRow.hidden ? 'false' : 'true' );
		} );
		// A choice replaces every field its box holds.
		latestRow.addEventListener( 'change', function ( event ) {
			var select = event.target.closest( 'select[data-pxol-fields]' );
			if ( ! select ) {
				return;
			}
			select.getAttribute( 'data-pxol-fields' ).split( ' ' ).forEach( function ( name ) {
				latestFields[ name ].value = '';
			} );
			var at = select.value.indexOf( ':' );
			if ( at > 0 ) {
				latestFields[ select.value.slice( 0, at ) ].value = select.value.slice( at + 1 );
			}
			filterLatest();
		} );
		var clearLatest = function ( event ) {
			if ( ! event.target.closest( '[data-pxol-clear]' ) ) {
				return;
			}
			if ( latestFields.repeats.value ) { // The other requests are not in the page.
				if ( ! event.target.closest( 'a' ) ) {
					window.location.href = latestChips.querySelector( '.pxol-clear-all' ).href;
				}
				return;
			}
			event.preventDefault();
			filtersOn().forEach( function ( name ) {
				latestFields[ name ].value = '';
			} );
			syncSelects();
			filterLatest();
			latestButton.focus( { preventScroll: true } );
		};
		latestRow.addEventListener( 'click', clearLatest );
		latestChips.addEventListener( 'click', clearLatest );
		latestChips.addEventListener( 'click', function ( event ) {
			var remove = event.target.closest( '[data-pxol-remove]' );
			if ( ! remove ) {
				return;
			}
			event.preventDefault();
			latestFields[ remove.getAttribute( 'data-pxol-remove' ) ].value = '';
			if ( 'repeats' === remove.getAttribute( 'data-pxol-remove' ) ) {
				latestPage = 1;
				latestUrl();
				window.location.reload();
				return;
			}
			syncSelects();
			filterLatest();
			( latestChips.querySelector( '[data-pxol-remove]' ) || latestButton ).focus();
		} );
		var narrowLatest = function ( event ) {
			var button = event.target.closest( '[data-pxol-narrow]' );
			if ( ! button || event.ctrlKey || event.metaKey || event.shiftKey ) {
				return;
			}
			event.preventDefault();
			latestFields[ button.getAttribute( 'data-pxol-narrow' ) ].value = button.getAttribute( 'data-pxol-value' );
			syncSelects();
			filterLatest();
			document.getElementById( 'pxol-latest' ).focus( { preventScroll: 'A' !== button.tagName } );
		};
		latestSummary.addEventListener( 'click', narrowLatest );
		latestBody.addEventListener( 'click', narrowLatest );
		latestPager.addEventListener( 'click', function ( event ) {
			var button = event.target.closest( '[data-pxol-page]' );
			if ( ! button || button.disabled ) {
				return;
			}
			latestPage = parseInt( button.getAttribute( 'data-pxol-page' ), 10 );
			drawLatest( true );
			latest.scrollIntoView( { block: 'start' } );
			latestUrl();
		} );
		drawLatest( false );

		// "Refresh": ask Cloudflare again and swap the section in place.
		var refreshForm = document.querySelector( '.pxol-latest-tools form:not(.pxol-csv)' );
		if ( ! refreshForm || ! window.fetch || ! strings.ajaxUrl ) {
			return;
		}
		refreshForm.addEventListener( 'submit', function ( event ) {
			event.preventDefault();
			var button = refreshForm.querySelector( 'button' );
			var section = latest.closest( '.pxol-latest-section' );
			if ( 'true' === button.getAttribute( 'aria-disabled' ) ) {
				return;
			}
			button.setAttribute( 'aria-disabled', 'true' ); // Not "disabled", which would lose the focus.
			section.querySelector( '.pxol-latest-message' ).textContent = strings.refreshing || '';
			var newest = latestRows.reduce( function ( most, row ) {
				return Math.max( most, parseInt( row.getAttribute( 'data-time' ), 10 ) );
			}, 0 );
			var data = new FormData( refreshForm );
			data.set( 'action', 'pxol_refresh_latest' );
			Object.keys( latestFields ).forEach( function ( name ) {
				data.set( latestFields[ name ].name, latestFields[ name ].value );
			} );
			window.fetch( strings.ajaxUrl, { method: 'POST', body: data, credentials: 'same-origin' } )
				.then( function ( response ) {
					return response.json();
				} )
				.then( function ( json ) {
					if ( ! json || ! json.success || ! json.data.latest ) {
						throw new Error( 'pxol' );
					}
					var holder = document.createElement( 'div' );
					holder.innerHTML = json.data.latest;
					var fresh = holder.firstElementChild;
					// Filters may have changed while Cloudflare was asked.
					fresh.querySelectorAll( '[data-pxol-filter]' ).forEach( function ( field ) {
						field.value = latestFields[ field.getAttribute( 'data-pxol-filter' ) ].value;
					} );
					var focused = section.contains( document.activeElement ) ? document.activeElement : null;
					var added = 0;
					section.replaceWith( fresh );
					startLatest( { sortKey: sortKey, sortDir: sortDir, page: latestPage, open: ! latestRow.hidden } );
					fresh.querySelectorAll( 'tr[data-time]' ).forEach( function ( row ) {
						var time = parseInt( row.getAttribute( 'data-time' ), 10 );
						( row.getAttribute( 'data-before' ) || '0' ).split( ' ' ).forEach( function ( before ) {
							added += time - parseInt( before, 10 ) > newest ? 1 : 0;
						} );
					} );
					if ( focused ) {
						( ( focused.id && document.getElementById( focused.id ) ) || fresh.querySelector( '.pxol-latest-tools button' ) ).focus( { preventScroll: true } );
					}
					document.querySelectorAll( '.pxol-updated' ).forEach( function ( el ) {
						el.textContent = json.data.updated;
					} );
					// Leave Notable events alone while one is being read.
					var notable = document.querySelector( '.pxol-notable' );
					if ( notable && ! notable.querySelector( 'details[open]' ) ) {
						holder.innerHTML = json.data.notable;
						notable.replaceWith( holder.firstElementChild );
					}
					window.setTimeout( function () { // After the new live region exists, so it is announced.
						fresh.querySelector( '.pxol-latest-message' ).textContent = json.data.message || ( added ? ( 1 === added ? strings.freshOne : format( strings.fresh || '%s', [ added ] ) ) : strings.freshNone ) || '';
					}, 100 );
				} )
				.catch( function () {
					HTMLFormElement.prototype.submit.call( refreshForm ); // The page explains what went wrong.
				} );
		} );
	};
	startLatest();

	// The heat map on Trends: one tab stop, moved through with the arrow
	// keys, and the numbers of the hour under the pointer or focus below it.
	var heat = document.querySelector( '.pxol-heat' );
	if ( heat ) {
		var heatTip = document.querySelector( '.pxol-heat-tip' );
		var heatStop = function ( cell ) {
			return cell.querySelector( 'a' ) || cell;
		};
		var heatShow = function ( event ) {
			var cell = event.target.closest( 'td[data-pxol-tip]' );
			heatTip.textContent = cell ? cell.getAttribute( 'data-pxol-tip' ) : '';
		};
		heat.setAttribute( 'role', 'grid' );
		heat.querySelectorAll( 'tbody td' ).forEach( function ( cell ) {
			cell.setAttribute( 'role', 'gridcell' );
			heatStop( cell ).tabIndex = -1;
		} );
		heatStop( heat.querySelector( 'tbody td a' ) ? heat.querySelector( 'tbody td a' ).parentNode : heat.querySelector( 'tbody td' ) ).tabIndex = 0;
		heat.addEventListener( 'mouseover', heatShow );
		heat.addEventListener( 'focusin', function ( event ) {
			heat.querySelectorAll( '[tabindex="0"]' ).forEach( function ( el ) {
				el.tabIndex = -1;
			} );
			event.target.tabIndex = 0;
			heatShow( event );
		} );
		heat.addEventListener( 'keydown', function ( event ) {
			var cell = event.target.closest( 'td' );
			if ( ! cell || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey ) {
				return;
			}
			var row = cell.parentNode;
			var by = 'rtl' === window.getComputedStyle( heat ).direction ? -1 : 1;
			var to = {
				ArrowLeft: row.cells[ cell.cellIndex - by ],
				ArrowRight: row.cells[ cell.cellIndex + by ],
				ArrowUp: row.previousElementSibling && row.previousElementSibling.cells[ cell.cellIndex ],
				ArrowDown: row.nextElementSibling && row.nextElementSibling.cells[ cell.cellIndex ],
				Home: row.cells[ 1 ],
				End: row.cells[ row.cells.length - 1 ]
			}[ event.key ];
			if ( to && 'TD' === to.tagName ) { // At an edge, let the page scroll.
				event.preventDefault();
				heatStop( to ).focus();
			}
		} );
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
